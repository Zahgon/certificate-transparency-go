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
	"net/http"
	"sync"

	"github.com/google/certificate-transparency-go/x509"
)

// Fixer contains methods to asynchronously fix certificate chains and
// properties to store information about each attempt that is made to fix a
// certificate chain.
type Fixer struct {
	toFix  chan *toFix
	chains chan<- []*x509.Certificate // Chains successfully fixed by the fixer
	errors chan<- *FixError

	active uint32

	reconstructed       uint32
	notReconstructed    uint32
	fixed               uint32
	notFixed            uint32
	validChainsProduced uint32
	validChainsOut      uint32

	wg    sync.WaitGroup
	cache *urlCache
}

// QueueChain adds the given cert and chain to the queue to be fixed by the
// fixer, with respect to the given roots.  Note: chain is expected to be in the
// order of cert --> root.
func (f *Fixer) QueueChain(cert *x509.Certificate, chain []*x509.Certificate, roots *x509.CertPool) {
	_ = "STUB: not implemented"
	return
}

// Wait for all the fixer workers to finish.
func (f *Fixer) Wait() { _ = "STUB: not implemented"; return }

func (f *Fixer) updateCounters(chains [][]*x509.Certificate, ferrs []*FixError) {
	_ = "STUB: not implemented"
	return
}

// No errors --> reconstructed
// VerifyFailed --> notReconstructed
// VerifyFailed but no FixFailed --> fixed
// VerifyFailed and FixFailed --> notFixed

// FixFailed error will only be present if a VerifyFailed error is, as
// fixChain() is only called if constructChain() fails.

// chainSlice contains chains of certificates. Applying Sort will sort in
// order of the first certificate in the chain, i.e. their leaf certificate.
// If two chains have equal leaf certificates, they will be sorted by the
// second certificate in the chain, and so on.  By this logic, a chain that
// is a subchain of another chain beginning at the leaf of the other chain,
// will come before the other chain after sorting.
//
// Example:
//
// Before sorting:
// A -> B -> C
// D
// A -> C
// A -> B
//
// After sorting:
// A -> B
// A -> B -> C
// A -> C
// D
type chainSlice struct {
	chains [][]*x509.Certificate
}

func min(a, b int) int { _ = "STUB: not implemented"; return 0 }

// Len implements sort.Sort(data Interface) for chainSlice.
func (c chainSlice) Len() int { _ = "STUB: not implemented"; return 0 }

// Less implements sort.Sort interface for chainSlice.
func (c chainSlice) Less(i, j int) bool { _ = "STUB: not implemented"; return false }

// Swap implements sort.Sort interface for chainSlice.
func (c chainSlice) Swap(i, j int) { _ = "STUB: not implemented"; return }

// removeSuperChains will remove super chains from the list of chains passed to
// it.  A super chain is considered to be a chain whose first x certificates are
// included in the list somewhere else as a whole chain.  Put another way, if
// there exists a chain A in the list, and another chain B that is A with some
// additional certificates chained onto the end, B is a super chain of A
// (and A is a subchain of B).
//
// Examples:
//  1. A -> B -> C is a super chain of A -> B, and both are super chains of A.
//  2. Z -> A -> B is not a super chain of A -> B, as A -> B is not at the
//     beginning of Z -> A -> B.
//  3. Calling removeSuperChains on:
//     A -> B -> C
//     A -> C
//     A -> B
//     A -> C -> D
//     will return:
//     A -> B
//     A -> C
//  4. Calling removeSuperChains on:
//     A -> B -> C
//     A -> C
//     A -> B
//     A -> C -> D
//     A
//     will return:
//     A
func removeSuperChains(chains [][]*x509.Certificate) [][]*x509.Certificate {
	_ = "STUB: not implemented"
	// Sort the list of chains using the sorting algorithm described above.
	// This will result in chains and their super chains being grouped together
	// in the list, with the shortest chain listed first in the group (i.e. a
	// chain, and then all its super chains - if any - listed directly after
	// that chain).
	return nil
}

// Start at the beginning of the list.

// Add the chain to the list of chains to be returned.

// Step past any super chains of the chain just added to the return list,
// without adding them to the return list.  We do not want super chains
// of other chains in our return list.  Due to the initial sort of the
// list, any super chains of a chain will come directly after said chain.

// When a chain that is not a super chain of the chain most
// recently added to the return list is found, move to that
// chain and start over.

func (f *Fixer) fixServer() { _ = "STUB: not implemented"; return }

// If handleChain() outputs valid chains that are subchains of other
// valid chains, (where the subchains start at the leaf)
// e.g. A -> B -> C and A -> B -> C -> D, only forward on the shorter
// of the chains.

func (f *Fixer) newFixServerPool(workerCount int) { _ = "STUB: not implemented"; return }

func (f *Fixer) logStats() { _ = "STUB: not implemented"; return }

// NewFixer creates a new asynchronous fixer and starts up a pool of
// workerCount workers.  Errors are pushed to the errors channel, and fixed
// chains are pushed to the chains channel.  client is used to try to get any
// missing certificates that are needed when attempting to fix chains.
func NewFixer(workerCount int, chains chan<- []*x509.Certificate, errors chan<- *FixError, client *http.Client, logStats bool) *Fixer {
	_ = "STUB: not implemented"
	return nil
}
