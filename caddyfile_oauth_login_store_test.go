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
	"testing"
)

func TestCaddyfileOAuthLoginStoreProviderSelection(t *testing.T) {
	params := oauthTestParams(t, oauthParserBase+`login store "shared name,comma" namespace "deployment name,comma"`)
	selection, ok := params["login_store"].(map[string]any)
	if !ok || selection["name"] != "shared name,comma" || selection["namespace"] != "deployment name,comma" {
		t.Fatal("shared provider parser changed encoded binding values")
	}
	if _, present := oauthTestParams(t, oauthParserBase)["login_store"]; present {
		t.Fatal("omission became an explicit shared backend")
	}
	for name, line := range map[string]string{
		"missing_name":            "login store",
		"missing_namespace":       "login store shared",
		"missing_namespace_value": "login store shared namespace",
		"wrong_keyword":           "login store shared scope deployment",
		"empty_name":              `login store "" namespace deployment`,
		"empty_namespace":         `login store shared namespace ""`,
		"extra":                   "login store shared namespace deployment extra",
		"duplicate":               "login store shared namespace deployment\nlogin store shared namespace deployment",
		"nested":                  "login store shared namespace deployment {\n}",
	} {
		t.Run(name, func(t *testing.T) {
			cfg, err := parseOAuthTest(oauthParserBase + line)
			if err == nil || len(cfg.IdentityProviders) != 0 {
				t.Fatal("malformed provider selection was accepted or partially published")
			}
		})
	}
}
