// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package x509

import (
	"syscall"
)

// Creates a new *syscall.CertContext representing the leaf certificate in an in-memory
// certificate store containing itself and all of the intermediate certificates specified
// in the opts.Intermediates CertPool.
//
// A pointer to the in-memory store is available in the returned CertContext's Store field.
// The store is automatically freed when the CertContext is freed using
// syscall.CertFreeCertificateContext.
func createStoreContext(leaf *Certificate, opts *VerifyOptions) (*syscall.CertContext, error) {
	_ = "STUB: not implemented"
	return nil, nil
}

// extractSimpleChain extracts the final certificate chain from a CertSimpleChain.
func extractSimpleChain(simpleChain **syscall.CertSimpleChain, count int) (chain []*Certificate, err error) {
	_ = "STUB: not implemented"
	return nil, nil
}

// Copy the buf, since ParseCertificate does not create its own copy.

// checkChainTrustStatus checks the trust status of the certificate chain, translating
// any errors it finds into Go errors in the process.
func checkChainTrustStatus(c *Certificate, chainCtx *syscall.CertChainContext) error {
	_ = "STUB: not implemented"
	return nil
}

// checkChainSSLServerPolicy checks that the certificate chain in chainCtx is valid for
// use as a certificate chain for a SSL/TLS server.
func checkChainSSLServerPolicy(c *Certificate, chainCtx *syscall.CertChainContext, opts *VerifyOptions) error {
	_ = "STUB: not implemented"
	return nil
}

// TODO(mkrautz): use the lChainIndex and lElementIndex fields
// of the CertChainPolicyStatus to provide proper context, instead
// using c.

// systemVerify is like Verify, except that it uses CryptoAPI calls
// to build certificate chains and verify them.
func (c *Certificate) systemVerify(opts *VerifyOptions) (chains [][]*Certificate, err error) {
	_ = "STUB: not implemented"
	return nil, nil
}

// If there's a DNSName set in opts, assume we're verifying
// a certificate from a TLS server.

// Both IE and Chrome allow certificates with
// Server Gated Crypto as well. Some certificates
// in the wild require them.

// CertGetCertificateChain will traverse Windows's root stores
// in an attempt to build a verified certificate chain. Once
// it has found a verified chain, it stops. MSDN docs on
// CERT_CHAIN_CONTEXT:
//
//   When a CERT_CHAIN_CONTEXT is built, the first simple chain
//   begins with an end certificate and ends with a self-signed
//   certificate. If that self-signed certificate is not a root
//   or otherwise trusted certificate, an attempt is made to
//   build a new chain. CTLs are used to create the new chain
//   beginning with the self-signed certificate from the original
//   chain as the end certificate of the new chain. This process
//   continues building additional simple chains until the first
//   self-signed certificate is a trusted certificate or until
//   an additional simple chain cannot be built.
//
// The result is that we'll only get a single trusted chain to
// return to our caller.

// Mitigate CVE-2020-0601, where the Windows system verifier might be
// tricked into using custom curve parameters for a trusted root, by
// double-checking all ECDSA signatures. If the system was tricked into
// using spoofed parameters, the signature will be invalid for the correct
// ones we parsed. (We don't support custom curves ourselves.)

func loadSystemRoots() (*CertPool, error) {
	_ = "STUB: not implemented"
	// TODO: restore this functionality on Windows. We tried to do
	// it in Go 1.8 but had to revert it. See Issue 18609.
	// Returning (nil, nil) was the old behavior, prior to CL 30578.
	// The if statement here avoids vet complaining about
	// unreachable code below.
	return nil, nil
}

// Copy the buf, since ParseCertificate does not create its own copy.
