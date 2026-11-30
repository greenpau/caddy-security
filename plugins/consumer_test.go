// Copyright 2026 Paul Greenberg greenpau@outlook.com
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

package plugins_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/caddyserver/caddy/v2"

	"github.com/greenpau/caddy-security/pkg/plugin"
	claims "github.com/greenpau/caddy-security/plugins/claims-enrichment-static"
	signing "github.com/greenpau/caddy-security/plugins/cryptographic-signing-rsapss"
	external "github.com/greenpau/caddy-security/plugins/external-authorization-httpjson"
)

func implements[T any](value any) bool { _, ok := value.(T); return ok }

// This binary imports the companions without the parent security app. Loading
// them must neither require that app nor link its registration as a side effect.
func TestCompanionModules(t *testing.T) {
	if _, err := caddy.GetModule("security"); err == nil {
		t.Fatal("companion modules unexpectedly imported the security app")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		module   caddy.Module
		contract func(any) bool
	}{
		{&claims.StaticClaimsEnrichment{ClaimsJSON: `{"department":"engineering","quota":9007199254740993}`}, implements[plugin.ClaimsEnrichmentBackendModule]},
		{&signing.RSAPSSAccessSigner{Name: "access", KeyFile: filepath.Join(dir, "key.pem"), KeyID: "primary", Issuer: "https://auth.example.test", Audience: "api"}, implements[plugin.AccessSignerBackendModule]},
		{&external.HTTPJSONExternalAuthorization{Endpoint: "https://policy.example.test/decide"}, implements[plugin.ExternalAuthorizationBackendModule]},
	} {
		t.Run(string(tc.module.CaddyModule().ID), func(t *testing.T) {
			before, err := json.Marshal(tc.module)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := caddy.NewContext(caddy.Context{Context: t.Context()})
			defer cancel()
			id := string(tc.module.CaddyModule().ID)
			loaded, err := ctx.LoadModuleByID(id, before)
			if err != nil {
				t.Fatalf("cannot load companion %s: %v", id, err)
			}
			if !tc.contract(loaded) {
				t.Fatal("loaded companion lost its typed app contract")
			}
			after, err := json.Marshal(loaded)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("module loading changed declarative configuration")
			}
			var invalid map[string]json.RawMessage
			if err := json.Unmarshal(before, &invalid); err != nil {
				t.Fatal(err)
			}
			invalid["unknown_setting"] = json.RawMessage(`true`)
			raw, err := json.Marshal(invalid)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ctx.LoadModuleByID(id, raw); err == nil {
				t.Fatal("module accepted an unknown native setting")
			}
		})
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatal("module loading unexpectedly acquired runtime storage")
	}
}
