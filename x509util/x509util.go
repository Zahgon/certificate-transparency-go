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

// Package x509util includes utility code for working with X.509
// certificates from the x509 package.
package x509util

import (
	"bytes"

	ct "github.com/google/certificate-transparency-go"
	"github.com/google/certificate-transparency-go/asn1"
	"github.com/google/certificate-transparency-go/x509"
	"github.com/google/certificate-transparency-go/x509/pkix"
)

// OIDForStandardExtension indicates whether oid identifies a standard extension.
// Standard extensions are listed in RFC 5280 (and other RFCs).
func OIDForStandardExtension(oid asn1.ObjectIdentifier) bool {
	_ = "STUB: not implemented"
	return false
}

// OIDInExtensions checks whether the extension identified by oid is present in extensions
// and returns how many times it occurs together with an indication of whether any of them
// are marked critical.
func OIDInExtensions(oid asn1.ObjectIdentifier, extensions []pkix.Extension) (int, bool) {
	_ = "STUB: not implemented"
	return 0, false
}

// String formatting for various X.509/ASN.1 types
func bitStringToString(b asn1.BitString) string {
	_ = "STUB: not implemented" // nolint:deadcode,unused
	return ""
}

func publicKeyAlgorithmToString(algo x509.PublicKeyAlgorithm) string {
	_ = "STUB: not implemented"
	// Use OpenSSL-compatible strings for the algorithms.
	return ""
}

// appendHexData adds a hex dump of binary data to buf, with line breaks
// after each set of count bytes, and with each new line prefixed with the
// given prefix.
func appendHexData(buf *bytes.Buffer, data []byte, count int, prefix string) {
	_ = "STUB: not implemented"
	return
}

func curveOIDToString(oid asn1.ObjectIdentifier) (t string, bitlen int) {
	_ = "STUB: not implemented"
	return "", 0
}

func publicKeyToString(_ x509.PublicKeyAlgorithm, pub interface{}) string {
	_ = "STUB: not implemented"
	return ""
}

func commaAppend(buf *bytes.Buffer, s string) { _ = "STUB: not implemented"; return }

func keyUsageToString(k x509.KeyUsage) string { _ = "STUB: not implemented"; return "" }

func extKeyUsageToString(u x509.ExtKeyUsage) string { _ = "STUB: not implemented"; return "" }

func attributeOIDToString(oid asn1.ObjectIdentifier) string {
	_ = "STUB: not implemented" // nolint:deadcode,unused
	return ""
}

// NameToString creates a string description of a pkix.Name object.
func NameToString(name pkix.Name) string { _ = "STUB: not implemented"; return "" }

// All of the defined attribute OIDs are of the form 2.5.4.N, and OIDAttribute is
// the 2.5.4 prefix ('id-at' in RFC 5280).

// OID is 'id-at N', so check the final value to figure out which attribute.

// covered by explicit fields

// OtherNameToString creates a string description of an x509.OtherName object.
func OtherNameToString(other x509.OtherName) string { _ = "STUB: not implemented"; return "" }

// GeneralNamesToString creates a string description of an x509.GeneralNames object.
func GeneralNamesToString(gname *x509.GeneralNames) string { _ = "STUB: not implemented"; return "" }

// CertificateToString generates a string describing the given certificate.
// The output roughly resembles that from openssl x509 -text.
func CertificateToString(cert *x509.Certificate) string { _ = "STUB: not implemented"; return "" }

// First display the extensions that are already cracked out

func showCritical(result *bytes.Buffer, critical bool) { _ = "STUB: not implemented"; return }

func showAuthKeyID(result *bytes.Buffer, cert *x509.Certificate) { _ = "STUB: not implemented"; return }

func showSubjectKeyID(result *bytes.Buffer, cert *x509.Certificate) {
	_ = "STUB: not implemented"
	return
}

func showKeyUsage(result *bytes.Buffer, cert *x509.Certificate) { _ = "STUB: not implemented"; return }

func showExtendedKeyUsage(result *bytes.Buffer, cert *x509.Certificate) {
	_ = "STUB: not implemented"
	return
}

func showBasicConstraints(result *bytes.Buffer, cert *x509.Certificate) {
	_ = "STUB: not implemented"
	return
}

func showSubjectAltName(result *bytes.Buffer, cert *x509.Certificate) {
	_ = "STUB: not implemented"
	return
}

// TODO(drysdale): include other name forms

func showNameConstraints(result *bytes.Buffer, cert *x509.Certificate) {
	_ = "STUB: not implemented"
	return
}

// TODO(drysdale): include other name forms

func showCertPolicies(result *bytes.Buffer, cert *x509.Certificate) {
	_ = "STUB: not implemented"
	return
}

// TODO(drysdale): Display any qualifiers associated with the policy

func showCRLDPs(result *bytes.Buffer, cert *x509.Certificate) { _ = "STUB: not implemented"; return }

// TODO(drysdale): Display other GeneralNames types, plus issuer/reasons/relative-name

func showAuthInfoAccess(result *bytes.Buffer, cert *x509.Certificate) {
	_ = "STUB: not implemented"
	return
}

// TODO(drysdale): Display other GeneralNames types

func showSubjectInfoAccess(result *bytes.Buffer, cert *x509.Certificate) {
	_ = "STUB: not implemented"
	return
}

func showAddressRange(prefix x509.IPAddressPrefix, afi uint16) string {
	_ = "STUB: not implemented"
	return ""
}

func showRPKIAddressRanges(result *bytes.Buffer, cert *x509.Certificate) {
	_ = "STUB: not implemented"
	return
}

func showASIDs(result *bytes.Buffer, asids *x509.ASIdentifiers, label string) {
	_ = "STUB: not implemented"
	return
}

func showRPKIASIdentifiers(result *bytes.Buffer, cert *x509.Certificate) {
	_ = "STUB: not implemented"
	return
}

func showCTPoison(result *bytes.Buffer, cert *x509.Certificate) { _ = "STUB: not implemented"; return }

func showCTSCT(result *bytes.Buffer, cert *x509.Certificate) { _ = "STUB: not implemented"; return }

func showCTLogSTHInfo(result *bytes.Buffer, cert *x509.Certificate) {
	_ = "STUB: not implemented"
	return
}

func showUnhandledExtensions(result *bytes.Buffer, cert *x509.Certificate) {
	_ = "STUB: not implemented"
	return
}

// Skip extensions that are already cracked out

func showSignature(result *bytes.Buffer, cert *x509.Certificate) { _ = "STUB: not implemented"; return }

// TODO(drysdale): remove this once all standard OIDs are parsed and printed.
func oidAlreadyPrinted(oid asn1.ObjectIdentifier) bool { _ = "STUB: not implemented"; return false }

// CertificateFromPEM takes a certificate in PEM format and returns the
// corresponding x509.Certificate object.
func CertificateFromPEM(pemBytes []byte) (*x509.Certificate, error) {
	_ = "STUB: not implemented"
	return nil, nil
}

// CertificatesFromPEM parses one or more certificates from the given PEM data.
// The PEM certificates must be concatenated.  This function can be used for
// parsing PEM-formatted certificate chains, but does not verify that the
// resulting chain is a valid certificate chain.
func CertificatesFromPEM(pemBytes []byte) ([]*x509.Certificate, error) {
	_ = "STUB: not implemented"
	return nil, nil
}

// ParseSCTsFromSCTList parses each of the SCTs contained within an SCT list.
func ParseSCTsFromSCTList(sctList *x509.SignedCertificateTimestampList) ([]*ct.SignedCertificateTimestamp, error) {
	_ = "STUB: not implemented"
	return nil, nil
}

// ExtractSCT deserializes an SCT from a TLS-encoded SCT.
func ExtractSCT(sctData *x509.SerializedSCT) (*ct.SignedCertificateTimestamp, error) {
	_ = "STUB: not implemented"
	return nil, nil
}

// MarshalSCTsIntoSCTList serializes SCTs into SCT list.
func MarshalSCTsIntoSCTList(scts []*ct.SignedCertificateTimestamp) (*x509.SignedCertificateTimestampList, error) {
	_ = "STUB: not implemented"
	return nil, nil
}

var pemCertificatePrefix = []byte("-----BEGIN CERTIFICATE")

// ParseSCTsFromCertificate parses any SCTs that are embedded in the
// certificate provided.  The certificate bytes provided can be either DER or
// PEM, provided the PEM data starts with the PEM block marker (i.e. has no
// leading text).
func ParseSCTsFromCertificate(certBytes []byte) ([]*ct.SignedCertificateTimestamp, error) {
	_ = "STUB: not implemented"
	return nil, nil
}
