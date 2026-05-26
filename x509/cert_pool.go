// Copyright 2011 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package x509

// CertPool is a set of certificates.
type CertPool struct {
	bySubjectKeyId map[string][]int
	byName         map[string][]int
	certs          []*Certificate
}

// NewCertPool returns a new, empty CertPool.
func NewCertPool() *CertPool { _ = "STUB: not implemented"; return nil }

func (s *CertPool) copy() *CertPool { _ = "STUB: not implemented"; return nil }

// SystemCertPool returns a copy of the system cert pool.
//
// Any mutations to the returned pool are not written to disk and do
// not affect any other pool returned by SystemCertPool.
//
// New changes in the system cert pool might not be reflected
// in subsequent calls.
func SystemCertPool() (*CertPool, error) { _ = "STUB: not implemented"; return nil, nil }

// Issue 16736, 18609:

// findPotentialParents returns the indexes of certificates in s which might
// have signed cert. The caller must not modify the returned slice.
func (s *CertPool) findPotentialParents(cert *Certificate) []int {
	_ = "STUB: not implemented"
	return nil
}

func (s *CertPool) contains(cert *Certificate) bool { _ = "STUB: not implemented"; return false }

// AddCert adds a certificate to a pool.
func (s *CertPool) AddCert(cert *Certificate) { _ = "STUB: not implemented"; return }

// Check that the certificate isn't being added twice.

// AppendCertsFromPEM attempts to parse a series of PEM encoded certificates.
// It appends any certificates found to s and reports whether any certificates
// were successfully parsed.
//
// On many Linux systems, /etc/ssl/cert.pem will contain the system wide set
// of root CAs in a format suitable for this function.
func (s *CertPool) AppendCertsFromPEM(pemCerts []byte) (ok bool) {
	_ = "STUB: not implemented"
	return false
}

// Subjects returns a list of the DER-encoded subjects of
// all of the certificates in the pool.
func (s *CertPool) Subjects() [][]byte { _ = "STUB: not implemented"; return nil }
