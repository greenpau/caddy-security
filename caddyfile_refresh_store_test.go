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
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/greenpau/go-authcrunch"
	"github.com/greenpau/go-authcrunch/pkg/authn"
	"go.uber.org/zap"
)

const refreshStoreTestRequired = "realms local\npublic origin https://auth.example.test\nbase path /auth\n"

func refreshStoreTestAdapt(body string) (*App, error) {
	return parseCookieApp("security {\n" + body + "\n}")
}
func TestRefreshStoreResolutionParity(t *testing.T) {
	const exact = "sessions, {env.REFRESH_SECOND}"
	t.Setenv("REFRESH_SECOND", "must-not-expand")
	secrets := &oauthRuntimeSecrets{Values: map[string]string{"selection": exact}}
	for _, native := range []bool{false, true} {
		t.Run(fmt.Sprint(native), func(t *testing.T) {
			app := tokenRefreshTestApp(t, "")
			if native {
				app.Config.AuthenticationPortals[0].RefreshTokens = &authn.TokenRefreshConfig{Enabled: true, Store: "secrets:oauth:selection", Realms: []string{"local"}, PublicOrigin: "https://auth.example.test", BasePath: "/auth"}
			} else {
				app = tokenRefreshTestApp(t, tokenRefreshTestBlock(refreshStoreTestRequired+"store secrets:oauth:selection"))
			}
			before, _ := json.Marshal(app)
			copied, _ := json.Marshal(app.Config)
			var resolved authcrunch.Config
			if json.Unmarshal(copied, &resolved) != nil {
				t.Fatal("cannot copy config")
			}
			if err := resolvePortalTokenRefresh(t.Context(), caddy.NewReplacer(), []SecretsManager{secrets}, &resolved, app.PortalTokenRefreshDirectives, zap.NewNop()); err != nil {
				t.Fatal("refresh selection resolution failed", err)
			}
			if resolved.AuthenticationPortals[0].RefreshTokens.Store != exact {
				t.Fatal("selection split or expanded more than once")
			}
			after, _ := json.Marshal(app)
			if !bytes.Equal(before, after) {
				t.Fatal("resolver test mutated declarative snapshot")
			}
		})
	}
	for _, value := range []string{"", " padded", "bad\nvalue", "bad\xff", strings.Repeat("a", 129)} {
		for _, native := range []bool{false, true} {
			t.Run(fmt.Sprintf("rejected/%d/%v", len(value), native), func(t *testing.T) {
				secrets := &oauthRuntimeSecrets{Values: map[string]string{"selection": value}}
				app := tokenRefreshTestApp(t, tokenRefreshTestBlock(refreshStoreTestRequired+"store secrets:oauth:selection"))
				if native {
					app.PortalTokenRefreshDirectives = nil
					app.Config.AuthenticationPortals[0].RefreshTokens = &authn.TokenRefreshConfig{Enabled: true, Store: "secrets:oauth:selection", Realms: []string{"local"}, PublicOrigin: "https://auth.example.test", BasePath: "/auth"}
				}
				if err := resolvePortalTokenRefresh(t.Context(), caddy.NewReplacer(), []SecretsManager{secrets}, app.Config, app.PortalTokenRefreshDirectives, zap.NewNop()); err == nil {
					t.Fatal("invalid resolved storage reference fell back to memory")
				}
			})
		}
	}
	// Keywords are literal; resolution cannot manufacture a new setting.
	app := tokenRefreshTestApp(t, tokenRefreshTestBlock(refreshStoreTestRequired+"{env.REFRESH_KEYWORD} sessions"))
	t.Setenv("REFRESH_KEYWORD", "store")
	if err := resolvePortalTokenRefresh(t.Context(), caddy.NewReplacer(), nil, app.Config, app.PortalTokenRefreshDirectives, zap.NewNop()); err == nil {
		t.Fatal("runtime keyword injection accepted")
	}
}
func TestRefreshStoreInputTextBeforeSnapshot(t *testing.T) {
	config := &authcrunch.Config{AuthenticationPortals: []*authn.PortalConfig{{Name: "portal", RefreshTokens: &authn.TokenRefreshConfig{Store: "bad\xff"}}}}
	if validateRefreshStoreInputText(config) == nil {
		t.Fatal("malformed native selector accepted")
	}
	app := &App{Config: config}
	err := app.Provision(caddy.Context{})
	if err == nil || !strings.Contains(err.Error(), "refresh storage selection text") {
		t.Fatal("app repaired invalid selector bytes before checking")
	}
	if config.AuthenticationPortals[0].RefreshTokens.Store != "bad\xff" {
		t.Fatal("pre-copy guard mutated input")
	}
}
func TestRefreshStoreDisabledResolution(t *testing.T) {
	for _, selected := range []bool{false, true} {
		config := &authcrunch.Config{AuthenticationPortals: []*authn.PortalConfig{{Name: "portal", RefreshTokens: &authn.TokenRefreshConfig{PublicOrigin: "unused", BasePath: "unused"}}}}
		if selected {
			config.AuthenticationPortals[0].RefreshTokens.Store = "sessions"
		}
		err := resolvePortalTokenRefresh(t.Context(), caddy.NewReplacer(), nil, config, nil, zap.NewNop())
		if selected && err == nil || !selected && err != nil {
			t.Fatal("disabled selection semantics changed", err)
		}
	}
}
