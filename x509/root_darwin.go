// Copyright 2013 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:generate go run root_darwin_arm_gen.go -output root_darwin_armx.go

package x509

import (
	"os"
	"strings"
)

var debugDarwinRoots = strings.Contains(os.Getenv("GODEBUG"), "x509roots=1")

func (c *Certificate) systemVerify(opts *VerifyOptions) (chains [][]*Certificate, err error) {
	_ = "STUB: not implemented"

	// This code is only used when compiling without cgo.
	// It is here, instead of root_nocgo_darwin.go, so that tests can check it
	// even if the tests are run with cgo enabled.
	// The linker will not include these unused functions in binaries built with cgo enabled.
	return nil, nil
}

// execSecurityRoots finds the macOS list of trusted root certificates
// using only command-line tools. This is our fallback path when cgo isn't available.
//
// The strategy is as follows:
//
//  1. Run "security trust-settings-export" and "security
//     trust-settings-export -d" to discover the set of certs with some
//     user-tweaked trust policy. We're too lazy to parse the XML
//     (Issue 26830) to understand what the trust
//     policy actually is. We just learn that there is _some_ policy.
//
//  2. Run "security find-certificate" to dump the list of system root
//     CAs in PEM format.
//
//  3. For each dumped cert, conditionally verify it with "security
//     verify-cert" if that cert was in the set discovered in Step 1.
//     Without the Step 1 optimization, running "security verify-cert"
//     150-200 times takes 3.5 seconds. With the optimization, the
//     whole process takes about 180 milliseconds with 1 untrusted root
//     CA. (Compared to 110ms in the cgo path)
func execSecurityRoots() (*CertPool, error) { _ = "STUB: not implemented"; return nil, nil }

// Note that this results in trusting roots from $HOME/... (the environment
// variable), which might not be expected.

// Fresh installs of Sierra use a slightly different path for the login keychain

// number of execs of 'security verify-cert', for debug stats

// Using 4 goroutines to pipe into verify-cert seems to be
// about the best we can do. The verify-cert binary seems to
// just RPC to another server with coarse locking anyway, so
// running 16 at a time for instance doesn't help at all. Due
// to the "if hasPolicy" check below, though, we will rarely
// (or never) call verify-cert on stock macOS systems, though.
// The hope is that we only call verify-cert when the user has
// tweaked their trust policy. These 4 goroutines are only
// defensive in the pathological case of many trust edits.

// Certificates not in SystemRootCertificates without user
// or admin trust settings are not trusted.

func forEachCertInKeychains(paths []string, f func(*Certificate)) error {
	_ = "STUB: not implemented"
	return nil
}

func verifyCertWithSystem(cert *Certificate) bool { _ = "STUB: not implemented"; return false }

// getCertsWithTrustPolicy returns the set of certs that have a
// possibly-altered trust policy. The keys of the map are capitalized
// sha1 hex of the raw cert.
// They are the certs that should be checked against `security
// verify-cert` to see whether the user altered the default trust
// settings. This code is only used for cgo-disabled builds.
func getCertsWithTrustPolicy() (map[string]bool, error) { _ = "STUB: not implemented"; return nil, nil }

// If there are no trust settings, the
// `security trust-settings-export` command
// fails with:
//    exit status 1, SecTrustSettingsCreateExternalRepresentation: No Trust Settings were found.
// Rather than match on English substrings that are probably
// localized on macOS, just interpret any failure to mean that
// there are no trust settings.

// Gather all the runs of 40 capitalized hex characters.
