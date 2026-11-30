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
	"fmt"

	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/greenpau/caddy-security/pkg/plugin"
	"github.com/greenpau/go-authcrunch"
	"github.com/greenpau/go-authcrunch/pkg/ids"
	"github.com/greenpau/go-authcrunch/pkg/registry"
)

var testStorageSidecars = []string{"-journal", "-wal", "-shm"}

type fileStorageFixture struct {
	IdentityProviderBackendModule
	IdentityStoreBackendModule
	MessagingProviderBackendModule
	RegistrationWorkflowBackendModule
	CredentialAuthenticatorBackendModule
	SecretsManager
	OAuthLoginStoreFactory
	RefreshStoreFactory
	Path          string
	Compatibility string
}

func (f *fileStorageFixture) StorageFile() (plugin.FileStorageConfig, error) {
	return plugin.FileStorageConfig{
		Path: filepath.Clean(f.Path), Sidecars: testStorageSidecars, Compatibility: f.Compatibility,
	}, nil
}

func TestTicketStorageNamespaces(t *testing.T) {
	for _, kind := range []string{"distinct", "shared_ticket", "different_ticket", "exclusive_ticket", "same", "hardlink", "ticket_hardlink", "symlink", "ancestor_symlink", "case_alias", "journal", "wal", "shm", "ticket_journal", "other_sidecar", "sidecar_hardlink", "dangling"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			first := identityProviderStorageFile{path: filepath.Join(dir, "tickets.db"), ticket: true, managed: true, sidecars: testStorageSidecars, compatibility: "test/ticket"}
			second := identityProviderStorageFile{path: filepath.Join(dir, "accounts.db"), managed: true, sidecars: testStorageSidecars}
			var retained string
			writeSentinel := func(path string) {
				t.Helper()
				if err := os.WriteFile(path, []byte("existing private evidence"), 0600); err != nil {
					t.Fatal(err)
				}
				retained = path
			}
			switch kind {
			case "shared_ticket", "different_ticket", "exclusive_ticket":
				second.path, second.ticket = first.path, true
				switch kind {
				case "shared_ticket":
					second.compatibility = first.compatibility
				case "different_ticket":
					second.compatibility = "another/ticket"
				case "exclusive_ticket":
					first.compatibility = ""
				}
			case "same":
				second.path = first.path
			case "hardlink", "ticket_hardlink":
				writeSentinel(first.path)
				if err := os.Link(first.path, second.path); err != nil {
					t.Fatal(err)
				}
				second.ticket = kind == "ticket_hardlink"
			case "symlink":
				writeSentinel(first.path)
				if err := os.Symlink(first.path, second.path); err != nil {
					t.Fatal(err)
				}
			case "ancestor_symlink":
				alias := filepath.Join(dir, "alias")
				if err := os.Symlink(dir, alias); err != nil {
					t.Fatal(err)
				}
				second.path = filepath.Join(alias, "tickets.db")
			case "case_alias":
				second.path = filepath.Join(dir, "TICKETS.DB")
			case "journal", "wal", "shm":
				second.path = first.path + "-" + kind
			case "ticket_journal":
				second.path, second.ticket = first.path+"-journal", true
			case "other_sidecar":
				first.path = second.path + "-journal"
			case "sidecar_hardlink":
				writeSentinel(first.path + "-journal")
				if err := os.Link(retained, second.path); err != nil {
					t.Fatal(err)
				}
			case "dangling":
				if err := os.Symlink(filepath.Join(dir, "missing"), second.path); err != nil {
					t.Fatal(err)
				}
			}
			before, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			err = validateTicketStorageFiles([]identityProviderStorageFile{first, second})
			wantError := kind != "distinct" && kind != "shared_ticket"
			if (err != nil) != wantError || err != nil && strings.Contains(err.Error(), dir) {
				t.Fatal("storage namespace admission or private-path redaction changed", err)
			}
			after, err := os.ReadDir(dir)
			if err != nil || len(before) != len(after) {
				t.Fatal("read-only storage validation created entries", err)
			}
			if retained != "" {
				data, err := os.ReadFile(retained)
				if err != nil || string(data) != "existing private evidence" {
					t.Fatal("storage validation changed existing evidence", err)
				}
			}
		})
	}
}

func TestAppIdentityProviderStorageCategories(t *testing.T) {
	for _, kind := range []string{"account", "outbox", "pending", "api_key", "secret", "local", "dropbox", "memory", "shared_ticket"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "tickets.db")
			app := &App{identityProviders: []preparedIdentityProvider{{module: &fileStorageFixture{Path: path, Compatibility: "test/ticket"}}}}
			config := &authcrunch.Config{}
			switch kind {
			case "account":
				app.identityStores = []preparedIdentityStore{{module: &fileStorageFixture{Path: path}}}
			case "outbox":
				app.messagingProviders = []preparedMessagingProvider{{module: &fileStorageFixture{Path: path}}}
			case "pending":
				app.registrationWorkflows = []preparedRegistrationWorkflow{{module: &fileStorageFixture{Path: path}}}
			case "api_key":
				app.credentialAuthenticators = []preparedCredentialAuthenticator{{module: &fileStorageFixture{Path: path}}}
			case "secret":
				app.secretsManagers = []SecretsManager{&fileStorageFixture{Path: path}}
			case "local", "memory":
				localPath := path
				if kind == "memory" {
					localPath = ":memory:"
				}
				config.IdentityStores = []*ids.IdentityStoreConfig{{Kind: "local", Params: map[string]any{"path": localPath}}}
			case "dropbox":
				config.UserRegistration = &registry.Config{LocalProviders: []*registry.LocalUserRegistryProvider{{Dropbox: path}}}
			case "shared_ticket":
				app.identityProviders = append(app.identityProviders, preparedIdentityProvider{module: &fileStorageFixture{Path: path, Compatibility: "test/ticket"}})
			}
			err := app.validateIdentityProviderFiles(config)
			if (err != nil) != (kind != "memory" && kind != "shared_ticket") {
				t.Fatal("configured storage category escaped ticket namespace validation", err)
			}
			entries, err := os.ReadDir(dir)
			if err != nil || len(entries) != 0 {
				t.Fatal("namespace validation opened storage", err)
			}
		})
	}
}

func TestTicketStorageNormalizedPaths(t *testing.T) {
	for _, kind := range []string{"ticket", "other_managed", "sidecar", "local_distinct", "local_alias"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			other := t.TempDir()
			child := filepath.Join(other, "child")
			if err := os.Mkdir(child, 0700); err != nil {
				t.Fatal(err)
			}
			link := filepath.Join(dir, "link")
			if err := os.Symlink(child, link); err != nil {
				t.Fatal(err)
			}
			// Preserve the native spelling: filepath.Join would clean it here.
			raw := link + string(filepath.Separator) + ".." + string(filepath.Separator) + "tickets.db"
			first := identityProviderStorageFile{path: filepath.Join(dir, "tickets.db"), ticket: true, managed: true, sidecars: testStorageSidecars, compatibility: "test/ticket"}
			second := identityProviderStorageFile{path: raw, managed: true, sidecars: testStorageSidecars}
			switch kind {
			case "ticket":
				first.path, second.path = raw, first.path
			case "sidecar":
				second.path += "-journal"
			case "local_distinct":
				second.managed = false
			case "local_alias":
				first.path = filepath.Join(other, "tickets.db")
				second.managed = false
			}
			first.path = filepath.Clean(first.path)
			if second.managed {
				second.path = filepath.Clean(second.path)
			} else {
				second.sidecars = nil
			}
			err := validateTicketStorageFiles([]identityProviderStorageFile{first, second})
			if (err != nil) != (kind != "local_distinct") {
				t.Fatal("storage admission disagrees with the backend's opened path", err)
			}
			for _, path := range []string{first.path, second.path} {
				if _, err := os.Stat(path); !os.IsNotExist(err) {
					t.Fatal("namespace validation created a database or sidecar", err)
				}
			}
		})
	}
}

func TestRegistrationStorageFiles(t *testing.T) {
	dir := t.TempDir()
	pending := identityProviderStorageFile{path: filepath.Join(dir, "pending"), managed: true, sidecars: []string{"-transaction"}}
	accounts := identityProviderStorageFile{path: filepath.Join(dir, "accounts"), managed: true, sidecars: []string{"-transaction"}}
	messages := identityProviderStorageFile{path: filepath.Join(dir, "messages"), managed: true, sidecars: []string{"-transaction"}}
	if err := validateRegistrationFiles(0, []identityProviderStorageFile{pending, accounts, messages}); err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]identityProviderStorageFile{
		{pending, pending}, {accounts, accounts}, {messages, messages},
		{pending, {path: pending.path + "-transaction"}},
		{accounts, {path: accounts.path + "-transaction"}},
		{messages, {path: messages.path + "-transaction"}},
	} {
		if err := validateRegistrationFiles(0, pair[:]); err == nil {
			t.Fatal("registration accepted overlapping backend files")
		}
	}
	if err := os.WriteFile(pending.path, []byte("pending"), 0600); err != nil {
		t.Fatal(err)
	}
	app := App{registrationWorkflows: []preparedRegistrationWorkflow{{files: []identityProviderStorageFile{pending, accounts, messages}}}}
	if err := app.validateRegistrationWorkflowFiles(); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(pending.path, accounts.path); err != nil {
		t.Fatal(err)
	}
	if err := app.validateRegistrationWorkflowFiles(); err == nil {
		t.Fatal("registration accepted a filesystem alias created after provisioning")
	}
}

type fileMetadataProbe func() (plugin.FileStorageConfig, error)

func (probe fileMetadataProbe) StorageFile() (plugin.FileStorageConfig, error) { return probe() }

func TestStorageFileMetadata(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data")
	config := plugin.FileStorageConfig{Path: path, Sidecars: []string{"-index", "-aux", "-index"}}
	read := fileMetadataProbe(func() (plugin.FileStorageConfig, error) { return config, nil })
	first, err := storageFileMetadata(read, identityProviderStorageFile{})
	if err != nil || len(first.sidecars) != 2 || first.sidecars[0] != "-aux" || first.sidecars[1] != "-index" {
		t.Fatalf("file storage metadata lost canonical sidecars: %+v, %v", first, err)
	}
	if config.Sidecars[0] != "-index" {
		t.Fatal("metadata canonicalization modified plugin-owned configuration")
	}
	config.Sidecars[0] = "different"
	if first.sidecars[1] != "-index" {
		t.Fatal("retained config aliases plugin-owned sidecars")
	}
	for _, source := range []fileMetadataProbe{
		func() (plugin.FileStorageConfig, error) { panic("private-sentinel") },
		func() (plugin.FileStorageConfig, error) {
			return plugin.FileStorageConfig{Path: path}, fmt.Errorf("private-sentinel")
		},
		func() (plugin.FileStorageConfig, error) {
			return plugin.FileStorageConfig{Path: path, Sidecars: []string{"-extra/child"}}, nil
		},
		func() (plugin.FileStorageConfig, error) {
			return plugin.FileStorageConfig{Path: "invalid/private-sentinel"}, nil
		},
	} {
		if _, err := storageFileMetadata(source, identityProviderStorageFile{}); err == nil || strings.Contains(err.Error(), "private-sentinel") {
			t.Fatal("invalid file plugin metadata escaped sanitized preflight", err)
		}
	}
}
