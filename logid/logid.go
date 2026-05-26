// Copyright 2017 Google LLC. All Rights Reserved.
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

// Package logid provides a type and accompanying helpers for manipulating log IDs.
package logid

import (
	"crypto/sha256"
)

// LogID is a unique identifier for a CT Log derived from its public key as described by RFC6962
// sect. 3.2.  Since it is derived from a SHA-256 hash, its length is fixed at 32 bytes.
type LogID [sha256.Size]byte

// FromBytes returns a LogID copied from the supplied byte slice.
func FromBytes(bytes []byte) (LogID, error) { _ = "STUB: not implemented"; return *new(LogID), nil }

// FromB64 returns a LogID from parsing the supplied base64-encoded Log ID.
func FromB64(logIDB64 string) (LogID, error) { _ = "STUB: not implemented"; return *new(LogID), nil }

// FromB64OrDie returns a LogID from parsing supplied base64-encoded data that we assert is
// already well-formed, so it 'cannot fail'.
func FromB64OrDie(logIDB64 string) LogID { _ = "STUB: not implemented"; return *new(LogID) }

// FromPubKeyB64 takes a base64 encoded DER public key, and converts it into
// a LogID, as defined in RFC6962 - i.e. the SHA-256 hash of the base64 decoded
// bytes of the log's public key.
func FromPubKeyB64(pubKeyB64 string) (LogID, error) {
	_ = "STUB: not implemented"
	return *new(LogID), nil
}

// FromPubKeyB64OrDie takes a base64 encoded DER public key, and converts it
// into a LogID, as defined in RFC6962 - i.e. the sha256 hash of the base64
// decoded bytes of the log's public key. This is for data that we assert is
// already well-formed, so it 'cannot fail'.
func FromPubKeyB64OrDie(pubKeyB64 string) LogID { _ = "STUB: not implemented"; return *new(LogID) }

// Bytes returns the raw bytes of the LogID, as a slice.
func (l LogID) Bytes() []byte {
	_ = "STUB: not implemented"

	// String base64-encodes a LogID for ease of debugging.
	return nil
}

func (l LogID) String() string { _ = "STUB: not implemented"; return "" }
