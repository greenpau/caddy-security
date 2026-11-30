// Copyright 2022 Paul Greenberg greenpau@outlook.com
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package security

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/caddyserver/caddy/v2"
	"github.com/greenpau/go-authcrunch"
	"github.com/greenpau/go-authcrunch/pkg/authn"
	"github.com/greenpau/go-authcrunch/pkg/authn/documents"
	"github.com/greenpau/go-authcrunch/pkg/authz"
	"go.uber.org/zap"

	"github.com/greenpau/caddy-security/pkg/plugin"
)

var (
	appName = "security"

	// Interface guards
	_ caddy.Provisioner  = (*App)(nil)
	_ caddy.Module       = (*App)(nil)
	_ caddy.App          = (*App)(nil)
	_ caddy.CleanerUpper = (*App)(nil)
)

func init() {
	caddy.RegisterModule(&App{})
}

type SecretsManager = plugin.SecretsManager

// App implements security manager.
type App struct {
	Name   string             `json:"-"`
	Config *authcrunch.Config `json:"config,omitempty"`

	OAuthRegistrationStore  *OAuthRegistrationStoreConfig `json:"oauth_registration_store,omitempty"`
	OAuthApplicationSources []*OAuthApplicationSource     `json:"oauth_application_sources,omitempty"`

	// OIDCProviderDirectives preserves complete provider bodies across Caddy JSON.
	// Reattach them after all explicit/stored applications are available, before
	// validating the runtime portal. Declarative JSON omits copied client snapshots.
	OIDCProviderDirectives map[string][]string `json:"oidc_provider_directives,omitempty"`

	// PortalCookieDirectives holds complete cookie snapshots awaiting runtime
	// replacement or a deferred refresh override, keyed by portal name. It replaces
	// that portal's CookieConfig after resolving token refresh configuration.
	PortalCookieDirectives map[string][]string `json:"portal_cookie_directives,omitempty"`

	// PortalTokenRefreshDirectives preserves complete token refresh bodies with
	// runtime references. Resolve and attach before validating runtime portals.
	PortalTokenRefreshDirectives map[string][]string `json:"portal_token_refresh_directives,omitempty"`

	// PortalDocumentsDirectives preserves complete Documents statements with
	// runtime references, independently of the other portal API settings.
	PortalDocumentsDirectives map[string][]string `json:"portal_documents_directives,omitempty"`

	// Access-token profiles retain complete deferred bodies separately for
	// portals and policies, which may have the same name.
	PortalAccessTokenProfileDirectives map[string][]string `json:"portal_access_token_profile_directives,omitempty"`
	PolicyAccessTokenProfileDirectives map[string][]string `json:"policy_access_token_profile_directives,omitempty"`

	// OAuthProviderDirectives retains complete, validated provider statements
	// with runtime references, keyed by provider name. Reparse after replacement
	// so driver defaults never become part of an unresolved secret lookup.
	OAuthProviderDirectives map[string][]string `json:"oauth_provider_directives,omitempty"`

	// OAuthAuthorizationDirectives retains complete policy statements with
	// runtime references. Resolve once before applying direct OAuth validation.
	OAuthAuthorizationDirectives map[string][]string `json:"oauth_authorization_directives,omitempty"`

	SecretsManagerConfigs []json.RawMessage `json:"secrets_managers,omitempty" caddy:"namespace=security.secrets inline_key=driver"`
	secretsManagers       []SecretsManager
	// CredentialAuthenticatorConfigs declares fresh API-key backends selected by
	// existing policy auth-proxy name/realm bindings. Handles are app-owned.
	CredentialAuthenticatorConfigs []json.RawMessage `json:"credential_authenticators,omitempty" caddy:"namespace=security.credential_authenticators inline_key=driver"`
	credentialAuthenticators       []preparedCredentialAuthenticator

	// IdentityStoreConfigs declares host-owned stores injected into the single
	// AuthCrunch root. Configuration modules never own the returned handles.
	IdentityStoreConfigs []json.RawMessage `json:"identity_stores,omitempty" caddy:"namespace=security.identity_stores inline_key=driver"`
	identityStores       []preparedIdentityStore

	// IdentityProviderConfigs declares caller-owned external login providers.
	IdentityProviderConfigs []json.RawMessage `json:"identity_providers,omitempty" caddy:"namespace=security.identity_providers inline_key=driver"`
	identityProviders       []preparedIdentityProvider

	// OAuthLoginStoreConfigs declares app-owned pending OAuth transaction stores.
	// Prepared factories are immutable; the root only borrows returned clients.
	OAuthLoginStoreConfigs []json.RawMessage `json:"oauth_login_stores,omitempty" caddy:"namespace=security.oauth_login_stores inline_key=driver"`
	oauthLoginStores       []preparedOAuthLoginStore

	// AccessSignerConfigs declares app-owned access signers. The root borrows
	// their immutable runtimes; private keys stay outside its exportable KMS.
	AccessSignerConfigs []json.RawMessage `json:"access_signers,omitempty" caddy:"namespace=security.access_signers inline_key=driver"`
	accessSigners       []preparedAccessSigner

	// RefreshStoreConfigs declares app-owned durable refresh stores. The root
	// borrows their handles and activates immutable views after state admission.
	RefreshStoreConfigs []json.RawMessage `json:"refresh_stores,omitempty" caddy:"namespace=security.refresh_stores inline_key=driver"`
	refreshStores       []preparedRefreshStore

	// DocumentsStoreConfigs declares external File Vault factories. AuthCrunch
	// opens and closes each selected backend with its owning portal.
	DocumentsStoreConfigs []json.RawMessage `json:"documents_stores,omitempty" caddy:"namespace=security.documents_stores inline_key=driver"`
	documentsFactories    map[string]documents.Factory
	documentsFiles        map[string]identityProviderStorageFile

	// MessagingProviderConfigs declares caller-owned notification backends.
	MessagingProviderConfigs []json.RawMessage `json:"messaging_providers,omitempty" caddy:"namespace=security.messaging inline_key=driver"`
	messagingProviders       []preparedMessagingProvider
	messagingWorkers         []*messagingWorker

	// RegistrationWorkflowConfigs declares caller-owned enrollment backends.
	RegistrationWorkflowConfigs []json.RawMessage `json:"registration_workflows,omitempty" caddy:"namespace=security.registration_workflows inline_key=driver"`
	registrationWorkflows       []preparedRegistrationWorkflow

	// ClaimsEnrichment binds host modules to individual authorization policies.
	ClaimsEnrichment []*ClaimsEnrichmentBinding `json:"claims_enrichment,omitempty"`
	claimsEnrichment []preparedClaimsEnrichment
	// ExternalAuthorization adds a required decision after each policy's local checks.
	ExternalAuthorization []*ExternalAuthorizationBinding `json:"external_authorization,omitempty"`
	externalAuthorization []preparedExternalAuthorization
	pluginContext         context.Context
	pluginClosers         []io.Closer

	server *authcrunch.Server
	logger *zap.Logger
	// Persistent runtimes are constructed only by Start. Caddy also calls
	// Provision during validation, which must not initialize durable state.
	runtimeConfig *authcrunch.Config
	// Immutable resolved constraints exist for both immediate and deferred roots.
	portalMounts map[string]portalMountBinding
	// Detached storage paths protect candidate and active Documents namespaces.
	storageInventory *appStorageInventory

	mu            sync.Mutex
	provisioned   bool
	disposing     bool
	requests      sync.WaitGroup
	cleanupOnce   sync.Once
	cleanupErr    error
	identityFiles []string
}

// CaddyModule returns the Caddy module information.
func (*App) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "security",
		New: func() caddy.Module { return new(App) },
	}
}

// Provision validates this Caddy configuration and constructs volatile runtimes.
// Persistent runtimes wait for Start so validation never initializes storage.
func (app *App) Provision(ctx caddy.Context) error {
	app.mu.Lock()
	defer app.mu.Unlock()
	if app.provisioned || app.disposing {
		return fmt.Errorf("security app instance cannot be reprovisioned")
	}
	app.provisioned = true
	if app.Config == nil {
		return fmt.Errorf("security app config is nil")
	}
	// JSON copying repairs invalid UTF-8. Reject malformed trust/selection text
	// before that repair could turn it into another valid named binding.
	if err := validateAccessTokenInputText(app.Config); err != nil {
		return err
	}
	if err := validateRefreshStoreInputText(app.Config); err != nil {
		return err
	}
	if err := validateDocumentsStoreInputText(app.Config); err != nil {
		return err
	}
	// Validation, runtime replacement, and NewServer all mutate configuration.
	// Keep the declarative input separate, including nested maps and slices.
	data, err := json.Marshal(app.Config)
	if err != nil {
		return fmt.Errorf("copy security app config: %w", err)
	}
	var config authcrunch.Config
	if err := json.Unmarshal(data, &config); err != nil {
		return fmt.Errorf("copy security app config: %w", err)
	}
	if err := app.resolveOAuthRegistrationConfig(ctx, &config); err != nil {
		return fmt.Errorf("resolve OAuth registrations: %w", err)
	}

	app.Name = appName
	app.logger = ctx.Logger(app)

	app.logger.Info(
		"provisioning app instance",
		zap.String("app", app.Name),
	)

	// LoadModule consumes raw JSON. Keep declarative module configuration intact
	// for introspection and fresh candidates; secret values stay in runtime copies.
	secretModules := &App{SecretsManagerConfigs: make([]json.RawMessage, len(app.SecretsManagerConfigs))}
	for i, raw := range app.SecretsManagerConfigs {
		secretModules.SecretsManagerConfigs[i] = append(json.RawMessage(nil), raw...)
	}
	secretsManagerConfigs, err := ctx.LoadModule(secretModules, "SecretsManagerConfigs")
	if err != nil {
		app.logger.Error(
			"app failed loading secrets manager plugins",
			zap.String("app_name", app.Name),
			zap.Error(err),
		)
		return err
	}

	seenSecrets := make(map[string]bool)
	for i, conf := range secretsManagerConfigs.([]any) {
		secretsManagerPlugin, ok := conf.(SecretsManager)
		if !ok {
			return fmt.Errorf("secrets manager %d has an incompatible module interface", i)
		}
		metadata := secretsManagerPlugin.GetConfig(ctx)
		id, _ := metadata["id"].(string)
		if id == "" || seenSecrets[id] {
			return fmt.Errorf("secrets manager %d requires a unique nonempty id", i)
		}
		seenSecrets[id] = true
		app.logger.Info(
			"loaded secrets manager plugin",
			zap.String("app_name", app.Name),
			zap.Any("config", metadata),
		)
		app.secretsManagers = append(app.secretsManagers, secretsManagerPlugin)
	}

	repl := caddy.NewReplacer()
	if err := resolveRuntimeAppConfigWithAccessTokens(ctx, repl, app.secretsManagers, &config, app.OAuthProviderDirectives, app.PortalTokenRefreshDirectives, app.OAuthAuthorizationDirectives, app.PortalDocumentsDirectives, app.PortalAccessTokenProfileDirectives, app.PolicyAccessTokenProfileDirectives, app.logger); err != nil {
		return app.privateConfigError("resolve runtime configuration", err)
	}
	// Apply resolved snapshots last so substituted paths are not expanded twice.
	if err := resolvePortalCookieDirectives(ctx, repl, app.secretsManagers, &config, app.PortalCookieDirectives, app.logger); err != nil {
		return app.privateConfigError("resolve portal cookies", err)
	}

	if err := app.prepareIdentityStores(ctx, &config); err != nil {
		return err
	}
	if err := app.prepareIdentityProviders(ctx, &config); err != nil {
		return err
	}
	if err := app.prepareOAuthLoginStores(ctx, &config); err != nil {
		return err
	}
	if err := app.prepareAccessSigners(ctx, &config); err != nil {
		return err
	}
	if err := app.prepareRefreshStores(ctx, &config); err != nil {
		return err
	}
	if err := app.prepareDocumentsStores(ctx, &config); err != nil {
		return err
	}
	if err := app.prepareMessagingProviders(ctx, &config); err != nil {
		return err
	}
	if err := app.prepareRegistrationWorkflows(ctx, &config); err != nil {
		return err
	}
	if err := config.Validate(); err != nil {
		err = app.privateConfigError("validate runtime configuration", err)
		app.logger.Error(
			"app failed validating config",
			zap.String("app_name", app.Name),
			zap.Error(err),
		)
		return err
	}

	// Check issuer isolation on the completed config, before construction.
	if err := validateOIDCProviderMounts(&config); err != nil {
		return err
	}
	if err := app.preparePortalMounts(&config); err != nil {
		return err
	}
	if err := app.prepareClaimsEnrichment(ctx, &config); err != nil {
		return err
	}
	if err := app.prepareExternalAuthorization(ctx, &config); err != nil {
		return err
	}
	if err := app.prepareCredentialAuthenticators(ctx, &config); err != nil {
		return err
	}
	if err := app.prepareStorageInventory(&config); err != nil {
		return app.privateConfigError("prepare storage inventory", err)
	}
	if config.State != nil {
		// Caddy provisions every candidate before starting any of its apps.
		// Reject persistent-to-persistent replacement at that boundary, before
		// the candidate HTTP app can publish routes. There is no public atomic
		// drain/close/construct/rollback contract for sharing a state directory.
		// The library remains the sole cross-process storage-lock owner.
		if current, err := caddy.ActiveContext().AppIfConfigured(appName); err == nil {
			if old, ok := current.(*App); ok && old != app {
				old.mu.Lock()
				live := old.runtimeConfig != nil && old.runtimeConfig.State != nil && old.server != nil && !old.disposing
				old.mu.Unlock()
				if live {
					return fmt.Errorf("persistent security runtime does not support overlapping reload; stop Caddy and wait for request drain before starting the replacement")
				}
			}
		}
	}
	if config.State != nil || len(app.documentsFactories) != 0 {
		// Named Documents factories may initialize durable stores. Open
		// their portal runtimes only when Caddy starts the configuration.
		app.runtimeConfig = &config
		return nil
	}
	return app.constructServer(&config)
}

// constructServer runs with app.mu held, before publishing admission.
func (app *App) constructServer(config *authcrunch.Config) error {
	if err := app.validateStorageInventory(config); err != nil {
		return err
	}
	if err := app.validateIdentityProviderFiles(config); err != nil {
		return err
	}
	if err := app.validateRegistrationWorkflowFiles(); err != nil {
		return err
	}
	// Local stores cache independent database snapshots. Until AuthCrunch can
	// coordinate those snapshots, overlapping owners must fail before NewServer
	// can initialize or overwrite users in a file used by the live deployment.
	files, err := reserveIdentityFiles(config)
	if err != nil {
		return app.privateConfigError("reserve identity storage", err)
	}
	app.identityFiles = files
	backendClosers, err := app.attachCredentialAuthenticators(app.pluginContext)
	if err != nil {
		closeErr := closePluginResources(backendClosers)
		releaseIdentityFiles(app.identityFiles)
		app.identityFiles = nil
		return errors.Join(err, closeErr)
	}

	identityStores, identityClosers, err := app.attachIdentityStores(app.pluginContext)
	backendClosers = append(backendClosers, identityClosers...)
	if err != nil {
		closeErr := closePluginResources(backendClosers)
		releaseIdentityFiles(app.identityFiles)
		app.identityFiles = nil
		return errors.Join(err, closeErr)
	}
	identityProviders, providerClosers, err := app.attachIdentityProviders(app.pluginContext)
	backendClosers = append(backendClosers, providerClosers...)
	if err != nil {
		closeErr := closePluginResources(backendClosers)
		releaseIdentityFiles(app.identityFiles)
		app.identityFiles = nil
		return errors.Join(err, closeErr)
	}
	messagingClosers, workers, err := app.attachMessagingProviders(app.pluginContext, config)
	backendClosers = append(backendClosers, messagingClosers...)
	if err != nil {
		closeErr := closePluginResources(backendClosers)
		releaseIdentityFiles(app.identityFiles)
		app.identityFiles = nil
		return errors.Join(err, closeErr)
	}
	registries, registrationClosers, err := app.attachRegistrationWorkflows(app.pluginContext, identityStores, config)
	backendClosers = append(backendClosers, registrationClosers...)
	if err != nil {
		closeErr := closePluginResources(backendClosers)
		releaseIdentityFiles(app.identityFiles)
		app.identityFiles = nil
		return errors.Join(err, closeErr)
	}
	oauthLoginStores, oauthLoginClosers, err := app.attachOAuthLoginStores(app.pluginContext)
	backendClosers = append(backendClosers, oauthLoginClosers...)
	if err != nil {
		closeErr := closePluginResources(backendClosers)
		releaseIdentityFiles(app.identityFiles)
		app.identityFiles = nil
		return errors.Join(err, closeErr)
	}
	accessSigners, accessSignerClosers, err := app.attachAccessSigners(app.pluginContext)
	backendClosers = append(backendClosers, accessSignerClosers...)
	if err != nil {
		closeErr := closePluginResources(backendClosers)
		releaseIdentityFiles(app.identityFiles)
		app.identityFiles = nil
		return errors.Join(err, closeErr)
	}
	refreshStores, refreshStoreClosers, err := app.attachRefreshStores(app.pluginContext)
	backendClosers = append(backendClosers, refreshStoreClosers...)
	if err != nil {
		closeErr := closePluginResources(backendClosers)
		releaseIdentityFiles(app.identityFiles)
		app.identityFiles = nil
		return errors.Join(err, closeErr)
	}
	server, err := authcrunch.NewServerWithOptions(config, app.logger, authcrunch.ServerOptions{
		IdentityStores:                   identityStores,
		IdentityProviders:                identityProviders,
		IdentityProviderAttachmentStores: app.identityProviderAttachmentStores(),
		UserRegistries:                   registries,
		OAuthLoginStores:                 oauthLoginStores,
		AccessSigners:                    accessSigners,
		RefreshStores:                    refreshStores,
		DocumentsFactories:               app.documentsFactories,
	})
	if err != nil {
		closeErr := closePluginResources(backendClosers)
		releaseIdentityFiles(app.identityFiles)
		app.identityFiles = nil
		if config.State != nil {
			// Do not put constructor details (possibly containing credentials)
			// into shared Caddy logs or admin API responses.
			return errors.Join(fmt.Errorf("persistent security runtime could not start; ensure the state directory is private and intact and stop its current owner before starting another instance (overlapping reload is unsupported)"), closeErr)
		}
		err = app.privateConfigError("construct runtime", err)
		app.logger.Error(
			"failed provisioning app server instance",
			zap.String("app", app.Name),
			zap.Error(err),
		)
		return errors.Join(err, closeErr)
	}
	claimsClosers, err := app.attachClaimsEnrichment(app.pluginContext, server)
	closers := append(backendClosers, claimsClosers...)
	if err == nil {
		var externalClosers []io.Closer
		externalClosers, err = app.attachExternalAuthorization(app.pluginContext, server)
		closers = append(closers, externalClosers...)
	}
	if err != nil {
		// The candidate has never admitted requests. Dispose its consumers before
		// their injected backends, and release files only after disposal.
		err = errors.Join(err, server.Close(), closePluginResources(closers))
		releaseIdentityFiles(app.identityFiles)
		app.identityFiles = nil
		return err
	}

	app.messagingWorkers = workers
	app.pluginClosers = closers
	app.server = server

	app.logger.Info(
		"provisioned app instance",
		zap.String("app", app.Name),
	)
	return nil
}

// AuthCrunch parser/constructor errors can include full resolved instructions.
// Once managers supply private values, publish only the failed phase, without
// retaining the underlying error in Caddy logs or admin API error responses.
func (app *App) privateConfigError(phase string, err error) error {
	if len(app.secretsManagers) != 0 {
		return fmt.Errorf("security app could not %s with private secrets", phase)
	}
	return err
}

// Start starts the App.
func (app *App) Start() error {
	app.mu.Lock()
	defer app.mu.Unlock()
	if app.disposing {
		return fmt.Errorf("security app is shutting down")
	}
	if app.runtimeConfig != nil && app.server == nil {
		if err := app.constructServer(app.runtimeConfig); err != nil {
			return err
		}
	}
	for _, worker := range app.messagingWorkers {
		worker.start()
	}
	app.logger.Debug(
		"started app instance",
		zap.String("app", app.Name),
	)
	return nil
}

// Stop leaves disposal to Cleanup. Caddy stops apps in unspecified order;
// HTTP handlers may still be using this app, even after the HTTP app's Stop.
func (app *App) Stop() error {
	app.logger.Debug(
		"stopped app instance",
		zap.String("app", app.Name),
	)
	return nil
}

// Cleanup prevents new AuthCrunch calls, drains calls already admitted, and
// disposes the runtime once. Caddy invokes it for abandoned candidates as well
// as retired configurations. HTTP shutdown is asynchronous during reload, so
// cancellation of the Caddy module context is not a request-drain guarantee.
// Only this app owns the server; individual route modules never close it.
func (app *App) Cleanup() error {
	app.cleanupOnce.Do(func() {
		app.mu.Lock()
		app.disposing = true
		app.mu.Unlock()
		app.requests.Wait()
		// Producers have returned. Cancel delivery before closing its queue.
		for _, worker := range app.messagingWorkers {
			worker.stop()
		}
		app.cleanupErr = errors.Join(app.server.Close(), closePluginResources(app.pluginClosers))
		releaseIdentityFiles(app.identityFiles)
	})
	return app.cleanupErr
}

// acquireRequest pins the runtime for an admitted handler/authenticator. Admission and
// WaitGroup.Add share the disposal lock, so no Add can race the cleanup Wait.
func (app *App) acquireRequest() (release func(), ok bool) {
	if app == nil {
		return nil, false
	}
	app.mu.Lock()
	defer app.mu.Unlock()
	if app.disposing || app.server == nil {
		return nil, false
	}
	app.requests.Add(1)
	return app.requests.Done, true
}

func (app *App) getPortal(s string) (*authn.Portal, error) {
	app.mu.Lock()
	defer app.mu.Unlock()
	if !app.disposing && app.server == nil && app.runtimeConfig != nil {
		for _, p := range app.runtimeConfig.AuthenticationPortals {
			if p.Name == s {
				return nil, nil // Declaration checked; Start has not run yet.
			}
		}
		return nil, fmt.Errorf("authentication portal %q not configured", s)
	}
	if app.disposing || app.server == nil {
		return nil, authcrunch.ErrServerClosed
	}
	return app.server.GetPortalByName(s)
}

func (app *App) getGatekeeper(s string) (*authz.Gatekeeper, error) {
	app.mu.Lock()
	defer app.mu.Unlock()
	if !app.disposing && app.server == nil && app.runtimeConfig != nil {
		for _, p := range app.runtimeConfig.AuthorizationPolicies {
			if p.Name == s {
				return nil, nil
			}
		}
		return nil, fmt.Errorf("authorization policy %q not configured", s)
	}
	if app.disposing || app.server == nil {
		return nil, authcrunch.ErrServerClosed
	}
	return app.server.GetGatekeeperByName(s)
}
