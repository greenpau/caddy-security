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
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/greenpau/go-authcrunch/pkg/authn/documents"

	"github.com/greenpau/caddy-security/pkg/plugin"
)

const documentsTestPrivateError = "private-documents-module-sentinel"

type documentsTestModule struct {
	Name string `json:"name,omitempty"`
	Path string `json:"path,omitempty"`
	Mode string `json:"mode,omitempty"`
}

func (documentsTestModule) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "security.documents_stores.vault_test",
		New: func() caddy.Module { return new(documentsTestModule) },
	}
}

func (m *documentsTestModule) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next()
	m.Name = d.Val()
	for d.NextBlock(0) {
		if d.Val() != "path" || !d.AllArgs(&m.Path) || m.Path == documentsTestPrivateError {
			return errors.New(documentsTestPrivateError)
		}
	}
	return nil
}

func (m *documentsTestModule) PrepareDocumentsStore() (plugin.DocumentsStoreFactory, error) {
	switch m.Mode {
	case "panic":
		panic(documentsTestPrivateError)
	case "prepare-fail":
		return nil, errors.New(documentsTestPrivateError)
	case "nil":
		return nil, nil
	}
	return *m, nil
}

func (m documentsTestModule) DocumentsStoreName() string { return m.Name }

func (m documentsTestModule) StorageFile() (plugin.FileStorageConfig, error) {
	return plugin.FileStorageConfig{Path: m.Path, Sidecars: testStorageSidecars, Compatibility: "test/documents"}, nil
}

var documentsStoreProbes sync.Map

type documentsStoreProbe struct {
	opens, closes int
	portal        string
	config        documents.Config
}

func (m documentsTestModule) NewDocumentsStore(ctx context.Context, config documents.Config, portal string) (documents.Backend, error) {
	var probe *documentsStoreProbe
	if value, ok := documentsStoreProbes.Load(m.Path); ok {
		probe = value.(*documentsStoreProbe)
		probe.opens++
		probe.portal, probe.config = portal, config
	}
	if m.Mode == "open-fail" {
		return &documentsTestBackend{probe: probe}, errors.New(documentsTestPrivateError)
	}
	if err := os.WriteFile(m.Path, nil, 0600); err != nil {
		return nil, err
	}
	return &documentsTestBackend{probe: probe}, nil
}

type documentsTestBackend struct {
	documents.Backend
	probe *documentsStoreProbe
}

func (*documentsTestBackend) PortalID() string { return "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" }

func (s *documentsTestBackend) Close() error {
	if s.probe != nil {
		s.probe.closes++
	}
	if s.Backend != nil {
		return s.Backend.Close()
	}
	return nil
}

type documentsTestWrongModule struct{}

func (documentsTestWrongModule) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "security.documents_stores.wrong_test",
		New: func() caddy.Module { return new(documentsTestWrongModule) },
	}
}

func init() {
	caddy.RegisterModule(documentsTestModule{})
	caddy.RegisterModule(documentsTestWrongModule{})
}

func documentsNamedTestApp(t *testing.T, mode string) (*App, string, *documentsStoreProbe) {
	t.Helper()
	app := documentsTestApp(t)
	path := documentsTestAppPath(t, app)
	app.DocumentsStoreConfigs = []json.RawMessage{
		caddyconfig.JSONModuleObject(&documentsTestModule{Name: "vault", Path: path, Mode: mode}, "driver", "vault_test", nil),
	}
	probe := new(documentsStoreProbe)
	documentsStoreProbes.Store(path, probe)
	t.Cleanup(func() { documentsStoreProbes.Delete(path) })
	return app, path, probe
}

func TestAppDocumentsNamedStoreLifecycle(t *testing.T) {
	app, path, probe := documentsNamedTestApp(t, "")
	t.Setenv("CADDY_TEST_DOCUMENTS_STORE", "vault")
	portal := app.Config.AuthenticationPortals[0]
	portal.Documents.Store = "{env.CADDY_TEST_DOCUMENTS_STORE}"
	original, err := json.Marshal(app)
	if err != nil {
		t.Fatal(err)
	}
	if err := provisionDocumentsTestApp(t, app); err != nil {
		t.Fatal(err)
	}
	snapshot, _ := json.Marshal(app)
	if string(snapshot) != string(original) {
		t.Fatal("provisioning changed Documents source declarations")
	}
	if app.server != nil || app.runtimeConfig == nil || probe.opens != 0 {
		t.Fatal("factory ran before Start")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("provisioning initialized a Documents backend")
	}
	if err := app.validatePortalMount("portal", "/tenant/auth"); err != nil {
		t.Fatal("named Documents mount was not admitted", err)
	}
	if err := app.validatePortalMount("portal", "/other"); err == nil {
		t.Fatal("named Documents accepted the wrong mount")
	}
	t.Setenv("CADDY_TEST_DOCUMENTS_STORE", "changed")
	app.DocumentsStoreConfigs[0][0] = 0
	portal.Documents.Realms[0] = "changed"
	if err := app.Start(); err != nil {
		t.Fatal(err)
	}
	got := probe.config
	if probe.opens != 1 || probe.portal != "portal" || got.Store != "vault" ||
		got.BasePath != "/tenant/auth" || got.PublicOrigin != "https://portal.example.test" ||
		len(got.Realms) != 1 || got.Realms[0] != "local" || got.MaxFileBytes == 0 {
		t.Fatalf("factory did not receive the frozen normalized portal configuration: %+v", got)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("Start did not initialize the selected backend", err)
	}
	if err := app.Cleanup(); err != nil || probe.closes != 1 {
		t.Fatalf("portal cleanup closed store %d times, error %v", probe.closes, err)
	}
	if err := app.Cleanup(); err != nil || probe.closes != 1 {
		t.Fatalf("repeated cleanup closed store %d times, error %v", probe.closes, err)
	}
}

func TestAppDocumentsNamedStoreAdmission(t *testing.T) {
	for _, tc := range []struct {
		name string
		mode string
		edit func(*App)
		want string
	}{
		{name: "undeclared", edit: func(app *App) {
			app.Config.AuthenticationPortals[0].Documents.Store = "unselected"
		}, want: "declared documents store"},
		{name: "missing store", edit: func(app *App) {
			app.Config.AuthenticationPortals[0].Documents.Store = ""
		}, want: "invalid documents configuration"},
		{name: "duplicate store", edit: func(app *App) {
			app.DocumentsStoreConfigs = append(app.DocumentsStoreConfigs, app.DocumentsStoreConfigs[0])
		}, want: "valid unique configuration"},
		{name: "multiple portals", edit: func(app *App) {
			portal := *app.Config.AuthenticationPortals[0]
			portal.Name = "second"
			app.Config.AuthenticationPortals = append(app.Config.AuthenticationPortals, &portal)
		}, want: "only one portal"},
		{name: "unregistered", edit: func(app *App) {
			app.DocumentsStoreConfigs[0] = json.RawMessage(`{"driver":"absent"}`)
		}, want: "module configuration failed"},
		{name: "invalid selection UTF8", edit: func(app *App) {
			app.Config.AuthenticationPortals[0].Documents.Store = string([]byte{0xff})
		}, want: "selection text is invalid"},
		{name: "invalid UTF8", edit: func(app *App) {
			app.DocumentsStoreConfigs[0] = []byte{0xff}
		}, want: "configuration is invalid"},
		{name: "wrong module", edit: func(app *App) {
			app.DocumentsStoreConfigs[0] = json.RawMessage(`{"driver":"wrong_test"}`)
		}, want: "incompatible module interface"},
		{name: "invalid name", edit: func(app *App) {
			app.DocumentsStoreConfigs[0] = json.RawMessage(`{"driver":"vault_test","name":" "}`)
		}, want: "valid unique configuration"},
		{name: "bad configuration", mode: "prepare-fail", want: "valid unique configuration"},
		{name: "provider panic", mode: "panic", want: "valid unique configuration"},
		{name: "absent factory", mode: "nil", want: "valid unique configuration"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app, _, probe := documentsNamedTestApp(t, tc.mode)
			if tc.edit != nil {
				tc.edit(app)
			}
			err := provisionDocumentsTestApp(t, app)
			if err == nil || !strings.Contains(err.Error(), tc.want) ||
				strings.Contains(err.Error(), documentsTestPrivateError) || probe.opens != 0 {
				t.Fatalf("unexpected named Documents admission result: %v", err)
			}
		})
	}
	t.Run("disabled", func(t *testing.T) {
		app, _, probe := documentsNamedTestApp(t, "open-fail")
		portal := app.Config.AuthenticationPortals[0]
		portal.API.DocumentsEnabled = false
		portal.Documents.Store = "undeclared"
		if err := provisionDocumentsTestApp(t, app); err != nil {
			t.Fatal(err)
		}
		if err := app.Start(); err != nil || probe.opens != 0 {
			t.Fatal("unused Documents store opened for a disabled API", err)
		}
	})
	t.Run("failed open", func(t *testing.T) {
		app, _, probe := documentsNamedTestApp(t, "open-fail")
		if err := provisionDocumentsTestApp(t, app); err != nil {
			t.Fatal(err)
		}
		err := app.Start()
		if err == nil || !strings.Contains(err.Error(), "construction failed") ||
			strings.Contains(err.Error(), documentsTestPrivateError) || probe.opens != 1 || probe.closes != 1 {
			t.Fatalf("failed factory leaked diagnostics or partial handles: %v (opened %d, closed %d)", err, probe.opens, probe.closes)
		}
	})
}

func TestPortalDocumentsNamedStoreCaddyfile(t *testing.T) {
	const portal = "enable documents api\ndocuments api store vault\ndocuments api public origin https://portal.example.test\ndocuments api realms local"
	for _, block := range []string{
		"driver vault_test\n path \"two words}\"",
		"path \"two words}\"\n driver vault_test",
	} {
		input := strings.Replace(cookiePortalInput(portal), "security {", "security {\n documents store vault {\n"+block+"\n }", 1)
		app, err := parseCookieApp(input)
		if err != nil {
			t.Fatal(err)
		}
		if len(app.DocumentsStoreConfigs) != 1 || app.Config.AuthenticationPortals[0].Documents.Store != "vault" {
			t.Fatal("adapter lost the named store binding")
		}
		var module documentsTestModule
		var inline map[string]any
		if err := json.Unmarshal(app.DocumentsStoreConfigs[0], &module); err != nil || module.Name != "vault" || module.Path != "two words}" {
			t.Fatalf("adapter changed original module arguments: %+v, error %v", module, err)
		}
		if err := json.Unmarshal(app.DocumentsStoreConfigs[0], &inline); err != nil || inline["driver"] != "vault_test" {
			t.Fatal("adapter omitted the inline module driver", err)
		}
	}
	for _, tc := range []struct{ input, want string }{
		{"documents store {\n driver vault_test\n }", "expected documents store name"},
		{"documents store vault", "expected documents store block"},
		{"documents store vault {\n }", "expected documents store block"},
		{"documents store vault {\n path plain\n }", "requires a driver"},
		{"documents store vault {\n \"driver\" vault_test\n }", "requires a driver"},
		{"documents store vault {\n driver\n }", "requires exactly one driver"},
		{"documents store vault {\n driver vault_test extra\n }", "requires exactly one driver"},
		{"documents store vault {\n driver vault_test\n driver vault_test\n }", "requires exactly one driver"},
		{"documents store vault {\n driver vault_test {\n path plain\n }\n }", "driver does not accept a block"},
		{"documents store vault {\n driver missing\n }", "driver is not registered"},
		{"documents store vault {\n driver wrong_test\n }", "incompatible module interface"},
		{"documents store vault {\n driver vault_test\n path " + documentsTestPrivateError + "\n }", "invalid documents store module configuration"},
	} {
		input := strings.Replace(cookiePortalInput(portal), "security {", "security {\n "+tc.input, 1)
		_, err := parseCookieApp(input)
		if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), documentsTestPrivateError) {
			t.Errorf("unexpected adaptation result for %q: %v", tc.want, err)
		}
	}
}
