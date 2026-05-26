// Copyright 2016 Google LLC. All Rights Reserved.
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

package ctfe

import (
	"crypto"
	"sync"

	ct "github.com/google/certificate-transparency-go"
)

// SignatureCache is a one-entry cache that stores the last generated signature
// for a given bytes input. It helps to reduce the number of signing
// operations, and the number of distinct signatures produced for the same
// input (some signing methods are non-deterministic).
type SignatureCache struct {
	mu    sync.RWMutex
	input []byte
	sig   ct.DigitallySigned
}

// GetSignature returns the latest signature for the given bytes input. If the
// input is not in the cache, it returns (_, false).
func (sc *SignatureCache) GetSignature(input []byte) (ct.DigitallySigned, bool) {
	_ = "STUB: not implemented"
	return *new(ct.DigitallySigned), false
}

// SetSignature associates the signature with the given bytes input.
func (sc *SignatureCache) SetSignature(input []byte, sig ct.DigitallySigned) {
	_ = "STUB: not implemented"
	return
}

// signV1TreeHead signs a tree head for CT. The input STH should have been
// built from a backend response and already checked for validity.
func signV1TreeHead(signer crypto.Signer, sth *ct.SignedTreeHead, cache *SignatureCache) error {
	_ = "STUB: not implemented"
	return nil
}

func buildV1SCT(signer crypto.Signer, leaf *ct.MerkleTreeLeaf) (*ct.SignedCertificateTimestamp, error) {
	_ = "STUB: not implemented"
	// Serialize SCT signature input to get the bytes that need to be signed
	return nil, nil
}
