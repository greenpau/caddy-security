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

package security

// Tests explicitly select companions. Production imports the host contracts
// only; operators select modules through xcaddy --with or their own main package.
import (
	claimsstatic "github.com/greenpau/caddy-security/plugins/claims-enrichment-static"
	signingrsapss "github.com/greenpau/caddy-security/plugins/cryptographic-signing-rsapss"
	externalhttpjson "github.com/greenpau/caddy-security/plugins/external-authorization-httpjson"
)

type RSAPSSAccessSigner = signingrsapss.RSAPSSAccessSigner
type rsapssAccessSignerFactory = signingrsapss.Factory
type StaticClaimsEnrichment = claimsstatic.StaticClaimsEnrichment
type HTTPJSONExternalAuthorization = externalhttpjson.HTTPJSONExternalAuthorization
type ExternalAuthorizationTLS = externalhttpjson.ExternalAuthorizationTLS
