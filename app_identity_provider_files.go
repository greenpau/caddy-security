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
	"path/filepath"
	"slices"
	"strings"

	"github.com/greenpau/go-authcrunch"

	"github.com/greenpau/caddy-security/pkg/plugin"
)

type identityProviderStorageFile struct {
	path          string
	openingPath   string
	keyRead       bool
	refresh       bool
	oauth         bool
	ticket        bool
	managed       bool
	sidecars      []string
	compatibility string
	documents     bool
	binding       documentsStorageBinding
}

// validateIdentityProviderFiles checks known storage namespaces before live
// backend construction. Secret modules have already read and closed their
// provisioning snapshots. Custom modules own their storage separation contract.
// These checks neither open files nor reserve local snapshot ownership.
func (app *App) validateIdentityProviderFiles(config *authcrunch.Config) error {
	files, err := app.configuredStorageFiles(config)
	if err != nil {
		return err
	}
	return validateTicketStorageFiles(files)
}

// configuredStorageFiles copies scalar paths without opening any backend. Keep
// every declared category even when no ticket is configured: a Documents portal
// in a later candidate must also protect the currently serving storage graph.
func (app *App) configuredStorageFiles(config *authcrunch.Config) ([]identityProviderStorageFile, error) {
	type candidate struct {
		source any
		file   identityProviderStorageFile
	}
	var candidates []candidate
	var files []identityProviderStorageFile
	for _, binding := range app.refreshStores {
		candidates = append(candidates, candidate{binding.factory, identityProviderStorageFile{refresh: true}})
	}
	for _, binding := range app.oauthLoginStores {
		candidates = append(candidates, candidate{binding.factory, identityProviderStorageFile{oauth: true}})
	}
	for _, binding := range app.identityProviders {
		candidates = append(candidates, candidate{binding.module, identityProviderStorageFile{ticket: true}})
	}
	for _, binding := range app.identityStores {
		candidates = append(candidates, candidate{source: binding.module})
	}
	for _, binding := range app.messagingProviders {
		candidates = append(candidates, candidate{source: binding.module})
	}
	for _, binding := range app.registrationWorkflows {
		candidates = append(candidates, candidate{source: binding.module})
	}
	for _, binding := range app.credentialAuthenticators {
		candidates = append(candidates, candidate{source: binding.module})
	}
	for _, manager := range app.secretsManagers {
		candidates = append(candidates, candidate{source: manager})
	}
	for _, candidate := range candidates {
		if meta, ok := candidate.source.(plugin.FileStorage); ok {
			file, err := storageFileMetadata(meta, candidate.file)
			if err != nil {
				return nil, err
			}
			files = append(files, file)
		}
	}
	if config != nil {
		for _, store := range config.IdentityStores {
			if store != nil && store.Kind == "local" {
				path, _ := store.Params["path"].(string)
				if path != ":memory:" {
					files = append(files, identityProviderStorageFile{path: path})
				}
			}
		}
		if config.UserRegistration != nil {
			for _, provider := range config.UserRegistration.LocalProviders {
				if provider != nil && provider.Dropbox != ":memory:" {
					files = append(files, identityProviderStorageFile{path: provider.Dropbox})
				}
			}
		}
	}
	return files, nil
}

func storageFileMetadata(source plugin.FileStorage, file identityProviderStorageFile) (metadata identityProviderStorageFile, err error) {
	defer func() {
		if recover() != nil {
			metadata, err = identityProviderStorageFile{}, fmt.Errorf("invalid plugin file storage metadata")
		}
	}()
	config, err := source.StorageFile()
	if err != nil || !filepath.IsAbs(config.Path) || filepath.Clean(config.Path) != config.Path || config.Path == string(filepath.Separator) ||
		strings.ContainsRune(config.Path, 0) {
		return identityProviderStorageFile{}, fmt.Errorf("invalid plugin file storage metadata")
	}
	for _, suffix := range config.Sidecars {
		if len(suffix) < 2 || (suffix[0] != '-' && suffix[0] != '.') || filepath.Base(suffix) != suffix || strings.ContainsRune(suffix, 0) {
			return identityProviderStorageFile{}, fmt.Errorf("invalid plugin file storage metadata")
		}
	}
	file.path, file.managed, file.compatibility = config.Path, true, config.Compatibility
	file.sidecars = slices.Clone(config.Sidecars)
	slices.Sort(file.sidecars)
	file.sidecars = slices.Compact(file.sidecars)
	return file, nil
}

func sharedFileStorage(first, second identityProviderStorageFile) bool {
	return first.compatibility != "" && first.compatibility == second.compatibility && slices.Equal(first.sidecars, second.sidecars)
}

func validateTicketStorageFiles(files []identityProviderStorageFile) error {
	if !slices.ContainsFunc(files, func(file identityProviderStorageFile) bool { return file.ticket }) {
		return nil
	}
	paths := make([][]string, len(files))
	for i, file := range files {
		var err error
		paths[i], err = storageFileNamespace(file)
		if err != nil {
			return fmt.Errorf("ticket identity provider storage namespace is unavailable")
		}
	}
	for i, file := range files {
		for j := range i {
			if !file.ticket && !files[j].ticket {
				continue
			}
			// Compatible ticket configurations can share one canonical file.
			// Different hardlink names cannot safely share ancillary files.
			if file.ticket && files[j].ticket && paths[i][0] == paths[j][0] && sharedFileStorage(file, files[j]) {
				continue
			}
			for _, path := range paths[i] {
				for _, other := range paths[j] {
					if sameIdentityFile(path, other) {
						return fmt.Errorf("ticket identity provider requires a distinct database and sidecar namespace")
					}
				}
			}
		}
	}
	return nil
}

// storageFileNamespace resolves the declared main path and its ancillary files.
// Local snapshot stores supply their raw paths and no sidecars.
func storageFileNamespace(file identityProviderStorageFile) ([]string, error) {
	base, err := identityFilePath(file.path)
	if err != nil {
		return nil, err
	}
	paths := []string{base}
	for _, suffix := range file.sidecars {
		sidecar, err := identityFilePath(base + suffix)
		if err != nil {
			return nil, err
		}
		paths = append(paths, sidecar)
	}
	return paths, nil
}
