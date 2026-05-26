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

package integration

import (
	"crypto"
	"time"

	"github.com/google/certificate-transparency-go/trillian/ctfe/configpb"
	"github.com/google/certificate-transparency-go/x509"

	ct "github.com/google/certificate-transparency-go"
)

// ChainGenerator encapsulates objects that can generate certificate chains for testing.
type ChainGenerator interface {
	// CertChain generates a certificate chain.
	CertChain() ([]ct.ASN1Cert, error)
	// PreCertChain generates a precertificate chain, and also returns the leaf TBS data
	PreCertChain() ([]ct.ASN1Cert, []byte, error)
}

// GeneratorFactory is a method that builds a Log-specific ChainGenerator.
type GeneratorFactory func(c *configpb.LogConfig) (ChainGenerator, error)

// SyntheticChainGenerator builds synthetic certificate chains based on
// a template chain and intermediate CA private key.
type SyntheticChainGenerator struct {
	chain    []ct.ASN1Cert
	leafCert *x509.Certificate
	caCert   *x509.Certificate
	// Signer which matches the caCert
	signer   crypto.Signer
	notAfter time.Time
}

// NewSyntheticChainGenerator returns a ChainGenerator that mints synthetic certificates based on the
// given template chain.  The provided signer should match the public key of the first issuer cert.
func NewSyntheticChainGenerator(chain []ct.ASN1Cert, signer crypto.Signer, notAfter time.Time) (ChainGenerator, error) {
	_ = "STUB: not implemented"
	return *new(ChainGenerator), nil
}

// CertChain builds a new synthetic chain with a fresh leaf cert, changing SubjectKeyId and re-signing.
func (g *SyntheticChainGenerator) CertChain() ([]ct.ASN1Cert, error) {
	_ = "STUB: not implemented"
	return nil, nil
}

// Randomize the subject key ID.

// Create a fresh certificate, signed by the intermediate CA, for the leaf.

// PreCertChain builds a new synthetic precert chain; also returns the leaf TBS data.
func (g *SyntheticChainGenerator) PreCertChain() ([]ct.ASN1Cert, []byte, error) {
	_ = "STUB: not implemented"
	return nil, nil, nil
}

// For later verification, build the leaf TBS data that is included in the log.

// buildLeafTBS builds the raw pre-cert data (a DER-encoded TBSCertificate) that is included
// in the log.
func buildLeafTBS(precertData []byte, preIssuer *x509.Certificate) ([]byte, error) {
	_ = "STUB: not implemented"
	return nil, nil
}

// makePreIssuerPrecertChain builds a precert chain where the pre-cert is signed by a new
// pre-issuer intermediate.
func makePreIssuerPrecertChain(chain []ct.ASN1Cert, issuer *x509.Certificate, signer crypto.Signer) ([]ct.ASN1Cert, []byte, error) {
	_ = "STUB: not implemented"
	return nil, nil, nil
}

// Create a new private key and intermediate CA cert to go with it.

// Set a new subject-key-id for the intermediate (to ensure it's different from the true
// issuer's subject-key-id).

// Parse the pre-issuer back to a fully-populated x509.Certificate.

// The leaf data has the poison removed and the issuance information changed.

// verifyChain checks that a chain of certificates validates locally.
func verifyChain(rawChain []ct.ASN1Cert) error { _ = "STUB: not implemented"; return nil }

// First verify signatures cert-by-cert.

// Now verify the chain as a whole

// Don't check path-len constraints

// SyntheticGeneratorFactory returns a function that creates per-Log ChainGenerator instances
// that create synthetic certificates (details of which are specified by the arguments).
func SyntheticGeneratorFactory(testDir, leafNotAfter string) (GeneratorFactory, error) {
	_ = "STUB: not implemented"
	return *new(GeneratorFactory), nil
}

// Build a synthetic generator for each target log.
