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

package fixchain

import (
	"sync"

	"github.com/google/certificate-transparency-go/x509"
)

type dedupedChain struct {
	certs []*x509.Certificate
}

func (d *dedupedChain) addCert(cert *x509.Certificate) {
	_ = "STUB: not implemented"
	// Check that the certificate isn't being added twice.
	return
}

func (d *dedupedChain) addCertToFront(cert *x509.Certificate) {
	_ = "STUB: not implemented"
	// Check that the certificate isn't being added twice.
	return
}

func newDedupedChain(chain []*x509.Certificate) *dedupedChain {
	_ = "STUB: not implemented"
	return nil
}

type lockedMap struct {
	m map[[hashSize]byte]bool
	sync.RWMutex
}

func newLockedMap() *lockedMap { _ = "STUB: not implemented"; return nil }

func (m *lockedMap) get(hash [hashSize]byte) bool { _ = "STUB: not implemented"; return false }

func (m *lockedMap) set(hash [hashSize]byte, b bool) { _ = "STUB: not implemented"; return }
