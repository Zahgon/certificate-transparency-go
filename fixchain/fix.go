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

// Package fixchain holds code to help fix the validation chains for certificates.
package fixchain

import (
	"net/http"

	"github.com/google/certificate-transparency-go/x509"
)

// Fix attempts to fix the certificate chain for the certificate that is passed
// to it, with respect to the given roots.  Fix returns a list of successfully
// constructed chains, and a list of errors it encountered along the way.  The
// presence of FixErrors does not mean the fix was unsuccessful.  Callers should
// check for returned chains to determine success.
func Fix(cert *x509.Certificate, chain []*x509.Certificate, roots *x509.CertPool, client *http.Client) ([][]*x509.Certificate, []*FixError) {
	_ = "STUB: not implemented"
	return nil, nil
}

const maxChainLength = 20

type toFix struct {
	cert  *x509.Certificate
	chain *dedupedChain
	roots *x509.CertPool
	opts  *x509.VerifyOptions
	cache *urlCache
}

func (fix *toFix) handleChain() ([][]*x509.Certificate, []*FixError) {
	_ = "STUB: not implemented"
	return nil, nil
}

func (fix *toFix) constructChain() ([][]*x509.Certificate, []*FixError) {
	_ = "STUB: not implemented"
	return nil, nil
}

// toFix.fixChain() tries to fix the certificate chain in the toFix struct for
// the cert in the toFix struct wrt the roots in the toFix struct.
// toFix.fixChain() uses the opts provided in the toFix struct to verify the
// chain, and uses the cache in the toFix struct to go and get any potentially
// missing intermediate certs.
// toFix.fixChain() returns a slice of valid and verified chains for this cert
// to the roots in the toFix struct, and a slice of the errors encountered
// during the fixing process.
func (fix *toFix) fixChain() ([][]*x509.Certificate, []*FixError) {
	_ = "STUB: not implemented"
	return nil,

		// Ensure the leaf certificate is included as part of the certificate chain.
		nil
}

// For each certificate in the given certificate chain...

// If the chains from this certificate have already been built and
// added to the pool of intermediates, skip.

// Build all the chains possible that begin from this certificate,
// and add each certificate found along the way to the pool of
// intermediates against which to verify fix.cert.  If the addition of
// these intermediates causes chains for fix.cert to be verified,
// fix.augmentIntermediates() will return those chains.

// If adding certs from the chains stemming from this cert resulted in
// successful verification of chains for fix.cert to fix.root, return
// the chains.

// Mark any seen certs that match certs in the original chain as already
// explored.

// TODO(katjoyce): Extend fixing algorithm to build all of the chains for
// toFix.cert and log all of the resulting intermediates.

// toFix.augmentIntermediates() builds all possible chains that stem from the
// given cert, and adds every certificate it finds in these chains to the pool
// of intermediate certs in toFix.opts.  Every time a new certificate is added
// to this pool, it tries to re-verify toFix.cert wrt toFix.roots.
// If this verification is ever successful, toFix.augmentIntermediates() returns
// the verified chains for toFix.cert wrt toFix.roots.  Also returned are any
// errors that were encountered along the way.
//
// toFix.augmentIntermediates() builds all possible chains from cert by using a
// recursive algorithm on the urls in the AIA information of each certificate
// discovered. length represents the position of the current given cert in the
// larger chain, and is used to impose a max length to which chains can be
// explored.  seen is a slice in which all certs that are encountered during the
// search are noted down.
func (fix *toFix) augmentIntermediates(cert *x509.Certificate, length int, seen map[[hashSize]byte]bool) ([][]*x509.Certificate, []*FixError) {
	_ = "STUB: not implemented"
	// If this cert takes the chain past maxChainLength, or if this cert has
	// already been explored, return.
	return nil, nil
}

// Mark this cert as already explored.

// Add this cert to the pool of intermediates.  If this results in successful
// verification of one or more chains for fix.cert, return the chains.

// For each url in the AIA information of cert, get the corresponding
// certificates and recursively build the chains from those certificates,
// adding every cert to the pool of intermediates, running the verifier at
// every cert addition, and returning verified chains of fix.cert as soon
// as they are found.

// Get the certs that correspond to the given url.
func (fix *toFix) getIntermediates(url string) ([]*x509.Certificate, *FixError) {
	_ = "STUB: not implemented"
	return nil, nil

	// PKCS#7 additions as (at time of writing) there is no standard Go PKCS#7
	// implementation
}
