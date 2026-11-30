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

package plugin

import (
	"context"

	"github.com/greenpau/go-authcrunch/pkg/authn/documents"
)

// DocumentsStoreBackendModule prepares an immutable File Vault backend factory.
// Preparation validates configuration without opening resources. Module cleanup
// never owns backends opened by the returned factory.
type DocumentsStoreBackendModule interface {
	PrepareDocumentsStore() (DocumentsStoreFactory, error)
}

// DocumentsStoreFactory binds detached backend settings to a named portal.
// NewDocumentsStore receives its normalized Documents settings and portal name.
// Each call transfers a fresh handle to the AuthCrunch portal, which closes it
// after request drain or failed construction. The context bounds setup. On
// failure, unwind acquisition or return a safely closable partial handle.
type DocumentsStoreFactory interface {
	DocumentsStoreName() string
	NewDocumentsStore(context.Context, documents.Config, string) (documents.Backend, error)
}
