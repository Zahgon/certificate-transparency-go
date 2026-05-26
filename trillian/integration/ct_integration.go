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

// Package integration holds test-only code for running tests on
// an integrated system of the CT personality and a Trillian log.
package integration

import (
	"context"
	"crypto"
	"net"
	"net/http"
	"time"

	"github.com/google/certificate-transparency-go/client"
	"github.com/google/certificate-transparency-go/trillian/ctfe"
	"github.com/google/certificate-transparency-go/trillian/ctfe/configpb"
	"github.com/google/certificate-transparency-go/x509"
	"github.com/google/trillian"
	"github.com/google/trillian/crypto/keyspb"
	"github.com/transparency-dev/merkle"

	ct "github.com/google/certificate-transparency-go"
)

const (
	reqStatsRE = `^http_reqs{ep="(\w+)",logid="(\d+)"} ([.\d]+)$`
	rspStatsRE = `^http_rsps{ep="(\w+)",logid="(\d+)",rc="(\d+)"} (?P<val>[.\d]+)$`
)

// DefaultTransport is a http Transport more suited for use in the hammer
// context.
// In particular it increases the number of reusable connections to the same
// host. This helps to prevent starvation of ports through TIME_WAIT when
// using the hammer with a high number of parallel chain submissions.
var DefaultTransport = &http.Transport{
	Proxy: http.ProxyFromEnvironment,
	DialContext: (&net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
	}).DialContext,
	MaxIdleConns:          1000,
	MaxIdleConnsPerHost:   1000,
	IdleConnTimeout:       90 * time.Second,
	TLSHandshakeTimeout:   10 * time.Second,
	ExpectContinueTimeout: 1 * time.Second,
}

// ClientPool describes an entity which produces LogClient instances.
type ClientPool interface {
	// Next returns the next LogClient instance to be used.
	Next() *client.LogClient
}

// RandomPool holds a collection of CT LogClient instances.
type RandomPool []*client.LogClient

var _ ClientPool = &RandomPool{}

// Next picks a random client from the pool.
func (p RandomPool) Next() *client.LogClient { _ = "STUB: not implemented"; return nil }

// NewRandomPool creates a pool which returns a random client from list of servers.
func NewRandomPool(servers string, pubKey *keyspb.PublicKey, prefix string, auth string) (ClientPool, error) {
	_ = "STUB: not implemented"
	return *new(ClientPool), nil
}

// testInfo holds per-test information.
type testInfo struct {
	prefix         string
	cfg            *configpb.LogConfig
	metricsServers string
	adminServer    string
	stats          *logStats
	pool           ClientPool
	hasher         merkle.LogHasher
}

func (t *testInfo) checkStats() error { _ = "STUB: not implemented"; return nil }

func (t *testInfo) client() *client.LogClient { _ = "STUB: not implemented"; return nil }

// awaitTreeSize loops until the an STH is retrieved that is the specified size (or larger, if exact is false).
func (t *testInfo) awaitTreeSize(ctx context.Context, size uint64, exact bool, mmd time.Duration) (*ct.SignedTreeHead, error) {
	_ = "STUB: not implemented"
	return nil, nil
}

// checkInclusionOf checks that a given certificate chain and associated SCT are included
// under a signed tree head.
func (t *testInfo) checkInclusionOf(ctx context.Context, chain []ct.ASN1Cert, sct *ct.SignedCertificateTimestamp, sth *ct.SignedTreeHead) error {
	_ = "STUB: not implemented"
	return nil
}

// checkInclusionOfPreCert checks a pre-cert is included at given index.
func (t *testInfo) checkInclusionOfPreCert(ctx context.Context, tbs []byte, issuer *x509.Certificate, sct *ct.SignedCertificateTimestamp, sth *ct.SignedTreeHead) error {
	_ = "STUB: not implemented"
	return nil
}

// checkPreCertEntry retrieves a pre-cert from a known index and checks it.
func (t *testInfo) checkPreCertEntry(ctx context.Context, precertIndex int64, tbs []byte) error {
	_ = "STUB: not implemented"
	return nil
}

// RunCTIntegrationForLog tests against the log with configuration cfg, with a set
// of comma-separated server addresses given by servers, assuming that testdir holds
// a variety of test data files.
// nolint: gocyclo
func RunCTIntegrationForLog(cfg *configpb.LogConfig, servers, metricsServers, testdir string, mmd time.Duration, stats *logStats) error {
	_ = "STUB: not implemented"
	return nil
}

// Stage 0: get accepted roots, which should just be the fake CA.

// Stage 1: get the STH, which should be empty.

// Stage 2: add a single cert (the intermediate CA), get an SCT.
// 0=int-ca, 1-20=leaves

// Display the SCT

// Keep getting the STH until tree size becomes 1 and check the cert is included.

// Stage 2.5: add the same cert, expect an SCT with the same timestamp as before.

// Stage 3: add a second cert, wait for tree size = 2

// Stage 4: get a consistency proof from size 1-> size 2.

//                 sth2
//                 / \
//  sth1   =>      a b
//    |            | |
//   d0           d0 d1
// So consistency proof is [b] and we should have:
//   sth2 == SHA256(0x01 | sth1 | b)

// Stage 4.5: get a consistency proof from size 0-> size 2, which should be empty.

// Stage 5: add certificates 2, 3, 4, 5,...N, for some random N in [4,20]

// Stage 6: keep getting the STH until tree size becomes 1 + N (allows for int-ca.cert).

// Stage 7: get a consistency proof from 2->(1+N).

// Stage 8: get entries [1, N] (start at 1 to skip int-ca.cert)

// The certificates might not be sequenced in the order they were uploaded, so
// compare the set of hashes.

// Stage 9: get an audit proof for each certificate we have an SCT for.

// Stage 10: attempt to upload a corrupt certificate.

// Stage 11: attempt to upload a certificate without chain.

// Stage 12: build and add a pre-certificate.

// Stage 13: retrieve and check pre-cert.

// Stage 14: get an inclusion proof for the precert.

// Stage 15: invalid consistency proof

// Stage 16: invalid inclusion proof; expect a client.RspError{404}.

// Stage 17: build and add a pre-certificate signed by a pre-issuer.

// Stage 18: retrieve and check pre-issued pre-cert.

// Stage 19: get an inclusion proof for the pre-issued precert.

// Final stats check.

// RunCTLifecycleForLog does a simple log lifecycle test. The log
// is assumed to be newly created when this test runs. A random number of
// entries are then submitted to build up a queue. The log is set to
// DRAINING state and the test checks that all the entries are integrated
// into the tree and we can verify a consistency proof to the latest entry.
func RunCTLifecycleForLog(cfg *configpb.LogConfig, servers, metricsServers, adminServer string, testDir string, mmd time.Duration, stats *logStats) error {
	_ = "STUB: not implemented"
	// Retrieve the test data.
	return nil
}

// Stage 0: get accepted roots, which should just be the fake CA.

// Stage 1: get the STH, which should be empty.

// Stage 2: add certificates 2, 3, 4, 5,...N, for some random N with
// at least 2000 so the queue builds up a bit.

// Stage 3: Set the log to DRAINING using the admin server.

// Stage 4a: Get an updated STH. We'll use this point for a consistency
// proof later.

// Stage 4b: Wait for the queue to drain and everything to be integrated.

// Stage 5. Get a consistency proof from sth1 to sth2 and verify it.

// Stage 6. Try to submit a chain and it should be rejected with 403.

// Stage 7a - Set the log state back to ACTIVE and submit again. This should
// be accepted.

// Stage 7b: Wait for that new certificate to be integrated.

// Stage 8 - Set the log to FROZEN using the admin server.

// Stage 9 - Try to upload the pre-cert again and it should be rejected
// with FORBIDDEN status.

// Stage 10 - Obtain latest STH and check it hasn't increased in size since
// the last submission.

// We know that anything queued was integrated so is should be impossible
// that the tree has grown. There is one extra certificate from the test
// that we could submit in Stage 7a.

// Final stats check.

// timeFromMS converts a timestamp in milliseconds (as used in CT) to a time.Time.
func timeFromMS(ts uint64) time.Time { _ = "STUB: not implemented"; return *new(time.Time) }

// GetChain retrieves a certificate from a file of the given name and directory.
func GetChain(dir, path string) ([]ct.ASN1Cert, error) { _ = "STUB: not implemented"; return nil, nil }

// CertsFromPEM loads X.509 certificates from the provided PEM-encoded data.
func CertsFromPEM(data []byte) []ct.ASN1Cert { _ = "STUB: not implemented"; return nil }

// checkCTConsistencyProof checks the given consistency proof.
func (t *testInfo) checkCTConsistencyProof(sth1, sth2 *ct.SignedTreeHead, pf [][]byte) error {
	_ = "STUB: not implemented"
	return nil
}

// buildNewPrecertData creates a new pre-certificate based on the given template cert (which is
// modified)
func buildNewPrecertData(cert, issuer *x509.Certificate, signer crypto.Signer) ([]byte, error) {
	_ = "STUB: not implemented"
	// Randomize the subject key ID.
	return nil, nil
}

// Add the CT poison extension.

// ASN.1 NULL

// Create a fresh certificate, signed by the issuer.

// MakeSigner creates a signer using the private key in the test directory.
func MakeSigner(testDir string) (crypto.Signer, error) {
	_ = "STUB: not implemented"
	return *new(crypto.Signer), nil
}

// Track HTTP requests/responses so we can check the stats exported by the log.
type logStats struct {
	logID int64
	reqs  map[string]int            // entrypoint =>count
	rsps  map[string]map[string]int // entrypoint => status => count

}

func newLogStats(logID int64) *logStats { _ = "STUB: not implemented"; return nil }

func (ls *logStats) expect(ep ctfe.EntrypointName, rc int) { _ = "STUB: not implemented"; return }

func (ls *logStats) fromServer(ctx context.Context, servers string) (*logStats, error) {
	_ = "STUB: not implemented"
	return nil, nil
}

func (ls *logStats) check(cfg *configpb.LogConfig, servers string) error {
	_ = "STUB: not implemented"
	return nil
}

// Now compare accumulated actual stats with what we expect to see.

func setTreeState(ctx context.Context, adminServer string, logID int64, state trillian.TreeState) error {
	_ = "STUB: not implemented"
	return nil
}

// NotAfterForLog returns a NotAfter time to be used for certs submitted
// to the given log instance, allowing for any temporal shard configuration.
func NotAfterForLog(c *configpb.LogConfig) (time.Time, error) {
	_ = "STUB: not implemented"
	return *new(time.Time), nil
}
