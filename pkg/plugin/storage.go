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

package plugin

// FileStorage exposes the immutable on-disk namespace of a plugin. Read this
// declaration without opening storage or acquiring runtime resources.
type FileStorage interface {
	StorageFile() (FileStorageConfig, error)
}

// FileStorageConfig supplies the opening path and optional ancillary files.
// Sidecars are suffixes appended to the main file's canonical name. A plugin
// owns normalization of Path and returns detached metadata.
type FileStorageConfig struct {
	Path     string
	Sidecars []string
	// Compatibility identifies the storage format and immutable settings
	// required for peers to share one canonical file. An empty value requests
	// exclusive file use. Sidecar suffixes must also agree when sharing.
	// Compatibility must not contain credentials or other private data.
	Compatibility string
}

// PortalMountMetadata exposes a validated, detached portal mount restriction.
// Reading it must not construct providers or inspect Caddy's route tree.
type PortalMountMetadata interface {
	PortalBasePath() (string, error)
}
