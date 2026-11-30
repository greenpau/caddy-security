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
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/caddyserver/caddy/v2"
	"github.com/greenpau/go-authcrunch"
	"github.com/greenpau/go-authcrunch/pkg/authn/documents"

	"github.com/greenpau/caddy-security/pkg/plugin"
)

func validDocumentsStoreName(name string) bool {
	return name != "" && len(name) <= 128 && utf8.ValidString(name) && strings.TrimSpace(name) == name &&
		!strings.ContainsFunc(name, unicode.IsControl)
}

// Reject malformed selection text before JSON cloning can repair UTF-8.
func validateDocumentsStoreInputText(config *authcrunch.Config) error {
	for _, portal := range config.AuthenticationPortals {
		if portal != nil && portal.Documents != nil && !utf8.ValidString(portal.Documents.Store) {
			return fmt.Errorf("documents store selection text is invalid")
		}
	}
	return nil
}

// Contain configuration-only calls, which cannot own runtime resources.
func prepareDocumentsStoreFactory(module plugin.DocumentsStoreBackendModule) (name string, factory plugin.DocumentsStoreFactory, err error) {
	defer func() {
		if recover() != nil {
			name, factory, err = "", nil, documents.ErrConfig
		}
	}()
	factory, err = module.PrepareDocumentsStore()
	if err != nil || factory == nil {
		return "", nil, documents.ErrConfig
	}
	name = factory.DocumentsStoreName()
	if !validDocumentsStoreName(name) {
		return "", nil, documents.ErrConfig
	}
	return name, factory, nil
}

// prepareDocumentsStores loads detached module settings and verifies selections
// before constructing the root. An unused declaration opens no store.
func (app *App) prepareDocumentsStores(ctx caddy.Context, config *authcrunch.Config) error {
	loader := &App{DocumentsStoreConfigs: make([]json.RawMessage, len(app.DocumentsStoreConfigs))}
	for i, raw := range app.DocumentsStoreConfigs {
		if !utf8.Valid(raw) {
			return fmt.Errorf("documents store %d configuration is invalid", i)
		}
		loader.DocumentsStoreConfigs[i] = slices.Clone(raw)
	}
	loaded, err := ctx.LoadModule(loader, "DocumentsStoreConfigs")
	if err != nil {
		return fmt.Errorf("documents store module configuration failed")
	}
	declared := make(map[string]documents.Factory, len(app.DocumentsStoreConfigs))
	files := make(map[string]identityProviderStorageFile)
	for i, entry := range loaded.([]any) {
		module, ok := entry.(plugin.DocumentsStoreBackendModule)
		if !ok {
			return fmt.Errorf("documents store %d has an incompatible module interface", i)
		}
		name, factory, err := prepareDocumentsStoreFactory(module)
		if err != nil || declared[name] != nil {
			return fmt.Errorf("documents store %d requires a valid unique configuration", i)
		}
		declared[name] = func(ctx context.Context, config documents.Config, portal string) (documents.Backend, error) {
			backend, err := factory.NewDocumentsStore(ctx, config, portal)
			if err != nil {
				return backend, fmt.Errorf("documents store %d construction failed", i)
			}
			return backend, nil
		}
		if metadata, ok := factory.(plugin.FileStorage); ok {
			file, err := storageFileMetadata(metadata, identityProviderStorageFile{documents: true})
			if err != nil {
				return fmt.Errorf("documents store %d storage metadata is invalid", i)
			}
			files[name] = file
		}
	}
	selected := make(map[string]documents.Factory)
	for i, portal := range config.AuthenticationPortals {
		if portal == nil {
			return fmt.Errorf("documents store encountered invalid portal %d", i)
		}
		if portal.API == nil || !portal.API.DocumentsEnabled || portal.Documents == nil || portal.Documents.Store == "" {
			continue
		}
		name := portal.Documents.Store
		if declared[name] == nil {
			return fmt.Errorf("portal %d requires a declared documents store", i)
		}
		if selected[name] != nil {
			return fmt.Errorf("a documents store can be selected by only one portal")
		}
		selected[name] = declared[name]
	}
	app.documentsFactories = selected
	app.documentsFiles = files
	return nil
}
