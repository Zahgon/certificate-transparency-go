// Copyright 2018 Google LLC. All Rights Reserved.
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

package core

import (
	"github.com/google/certificate-transparency-go/trillian/migrillian/configpb"
)

// LoadConfigFromFile reads MigrillianConfig from the given filename, which
// should contain text-protobuf encoded configuration data.
func LoadConfigFromFile(filename string) (*configpb.MigrillianConfig, error) {
	_ = "STUB: not implemented"
	return nil, nil
}

// ValidateMigrationConfig verifies that the migration config is sane.
func ValidateMigrationConfig(cfg *configpb.MigrationConfig) error {
	_ = "STUB: not implemented"
	// TODO(pavelkalinnikov): Also try to parse the public key.
	return nil
}

// ValidateConfig verifies that MigrillianConfig is correct. In particular:
// - Migration configs are valid (as per ValidateMigrationConfig).
// - Each migration config has a unique log ID.
func ValidateConfig(cfg *configpb.MigrillianConfig) error {
	_ = "STUB: not implemented"
	// Validate each MigrationConfig, and ensure that log IDs are unique.
	return nil
}
