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
	"strings"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"

	"github.com/greenpau/caddy-security/pkg/plugin"
)

// parseCaddyfileDocumentsStore owns the named header and driver selection.
// The selected module receives the name and the rest of the original block.
func parseCaddyfileDocumentsStore(d *caddyfile.Dispenser, app *App) error {
	args := d.RemainingArgsAsTokens()
	if len(args) != 2 || args[0].Text != "store" || args[0].Quoted() || !validDocumentsStoreName(args[1].Text) {
		return d.Errf("expected documents store name and block")
	}
	tokens := d.NextSegment()
	if len(tokens) < 3 || tokens[1].Text != "{" || tokens[1].Quoted() || tokens[len(tokens)-1].Text != "}" || tokens[len(tokens)-1].Quoted() {
		return d.Errf("expected documents store block")
	}
	body := caddyfile.NewDispenser(tokens)
	body.Next()
	driver := ""
	for body.NextBlock(0) {
		if body.Val() != "driver" || body.Token().Quoted() {
			body.NextSegment()
			continue
		}
		values := body.RemainingArgsAsTokens()
		if driver != "" || len(values) != 1 || !validDocumentsStoreName(values[0].Text) || strings.ContainsAny(values[0].Text, ".{} /\\") {
			return body.Errf("documents store requires exactly one driver")
		}
		if body.Next() {
			if body.Val() == "{" && !body.Token().Quoted() {
				return body.Errf("documents store driver does not accept a block")
			}
			body.Prev()
		}
		driver = values[0].Text
		tokens = body.DeleteN(2)
	}
	if driver == "" || body.Nesting() != 0 {
		return d.Errf("documents store requires a driver and complete block")
	}
	info, err := caddy.GetModule("security.documents_stores." + driver)
	if err != nil {
		return d.Errf("documents store driver is not registered")
	}
	module := info.New()
	parser, ok := module.(caddyfile.Unmarshaler)
	if _, factory := module.(plugin.DocumentsStoreBackendModule); !ok || !factory {
		return d.Errf("documents store driver has an incompatible module interface")
	}
	if err := parser.UnmarshalCaddyfile(caddyfile.NewDispenser(tokens)); err != nil {
		return d.Errf("invalid documents store module configuration")
	}
	encoded := caddyconfig.JSONModuleObject(module, "driver", driver, nil)
	if len(encoded) == 0 {
		return d.Errf("documents store module could not be serialized")
	}
	app.DocumentsStoreConfigs = append(app.DocumentsStoreConfigs, encoded)
	return nil
}
