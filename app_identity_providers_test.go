package security

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/greenpau/go-authcrunch"
	"github.com/greenpau/go-authcrunch/pkg/authn/enums/operator"
	"github.com/greenpau/go-authcrunch/pkg/authn/icons"
	"github.com/greenpau/go-authcrunch/pkg/idp"
	"github.com/greenpau/go-authcrunch/pkg/requests"
)

type externalProviderFixture struct {
	Name         string `json:"name"`
	Realm        string `json:"realm"`
	PublicOrigin string `json:"public_origin"`
	BasePath     string `json:"base_path"`
	Attachment   string `json:"attachment,omitempty"`
	OptIn        bool   `json:"opt_in,omitempty"`
}

func (externalProviderFixture) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "security.identity_providers.fixture", New: func() caddy.Module { return new(externalProviderFixture) }}
}

func (f *externalProviderFixture) IdentityProviderConfig() (*idp.ExternalIdentityProviderConfig, error) {
	return idp.NewExternalIdentityProviderConfig(f.Name, f.GetKind(), f.GetDriver(), f.Realm, f)
}

func (f *externalProviderFixture) NewIdentityProvider(context.Context) (idp.IdentityProvider, error) {
	return f, nil
}

func (f *externalProviderFixture) AttachmentStoreName() (string, error)  { return f.Attachment, nil }
func (f *externalProviderFixture) SupportsLocalIdentityAttachment() bool { return f.OptIn }
func (f *externalProviderFixture) GetName() string                       { return f.Name }
func (f *externalProviderFixture) GetRealm() string                      { return f.Realm }
func (*externalProviderFixture) GetKind() string                         { return "external-fixture" }
func (*externalProviderFixture) GetDriver() string                       { return "fixture" }
func (*externalProviderFixture) GetConfig() map[string]any               { return nil }
func (*externalProviderFixture) Configure() error                        { return nil }
func (*externalProviderFixture) Configured() bool                        { return true }
func (*externalProviderFixture) Request(operator.Type, *requests.Request) error {
	return errors.New("fixture does not authenticate")
}
func (*externalProviderFixture) GetLoginIcon() *icons.LoginIcon     { return icons.NewLoginIcon("local") }
func (*externalProviderFixture) GetLogoutURL() string               { return "" }
func (*externalProviderFixture) GetIdentityTokenCookieName() string { return "" }
func (f *externalProviderFixture) PortalBasePath() (string, error) {
	if f.BasePath == "" {
		return "/auth", nil
	}
	return f.BasePath, nil
}

func init() { caddy.RegisterModule(externalProviderFixture{}) }

func TestExternalProviderAttachmentOptIn(t *testing.T) {
	for _, tc := range []struct {
		name, attachment, selected string
		optIn, invalid             bool
	}{
		{name: "default", attachment: "missing"},
		{name: "selected", attachment: "local", selected: "local", optIn: true},
		{name: "missing", attachment: "missing", optIn: true, invalid: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, stop := caddy.NewContext(caddy.Context{Context: t.Context()})
			t.Cleanup(stop)
			cfg := lifecycleConfig()
			cfg.ExternalIdentityProviders = nil
			f := &externalProviderFixture{Name: "external", Realm: "external", Attachment: tc.attachment, OptIn: tc.optIn}
			app := &App{IdentityProviderConfigs: []json.RawMessage{caddyconfig.JSONModuleObject(f, "driver", "fixture", nil)}}
			err := app.prepareIdentityProviders(ctx, cfg)
			if (err != nil) != tc.invalid || err != nil && !strings.Contains(err.Error(), "configured local identity store") {
				t.Fatalf("unexpected attachment validation: %v", err)
			}
			if app.identityProviderAttachmentStores()[f.Name] != tc.selected {
				t.Fatal("attachment admission changed the selected owner")
			}
		})
	}
}

func identityProviderTestConfig() *authcrunch.Config {
	config := lifecycleConfig()
	config.UserRegistration = nil
	config.IdentityStores = nil
	config.AuthenticationPortals[0].IdentityStores = nil
	config.AuthenticationPortals[0].IdentityProviders = []string{"application"}
	return config
}
