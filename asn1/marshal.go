// Copyright 2009 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package asn1

import (
	"math/big"
	"reflect"
	"time"
)

var (
	byte00Encoder encoder = byteEncoder(0x00)
	byteFFEncoder encoder = byteEncoder(0xff)
)

// encoder represents an ASN.1 element that is waiting to be marshaled.
type encoder interface {
	// Len returns the number of bytes needed to marshal this element.
	Len() int
	// Encode encodes this element by writing Len() bytes to dst.
	Encode(dst []byte)
}

type byteEncoder byte

func (c byteEncoder) Len() int { _ = "STUB: not implemented"; return 0 }

func (c byteEncoder) Encode(dst []byte) { _ = "STUB: not implemented"; return }

type bytesEncoder []byte

func (b bytesEncoder) Len() int { _ = "STUB: not implemented"; return 0 }

func (b bytesEncoder) Encode(dst []byte) { _ = "STUB: not implemented"; return }

type stringEncoder string

func (s stringEncoder) Len() int { _ = "STUB: not implemented"; return 0 }

func (s stringEncoder) Encode(dst []byte) { _ = "STUB: not implemented"; return }

type multiEncoder []encoder

func (m multiEncoder) Len() int { _ = "STUB: not implemented"; return 0 }

func (m multiEncoder) Encode(dst []byte) { _ = "STUB: not implemented"; return }

type taggedEncoder struct {
	// scratch contains temporary space for encoding the tag and length of
	// an element in order to avoid extra allocations.
	scratch [8]byte
	tag     encoder
	body    encoder
}

func (t *taggedEncoder) Len() int { _ = "STUB: not implemented"; return 0 }

func (t *taggedEncoder) Encode(dst []byte) { _ = "STUB: not implemented"; return }

type int64Encoder int64

func (i int64Encoder) Len() int { _ = "STUB: not implemented"; return 0 }

func (i int64Encoder) Encode(dst []byte) { _ = "STUB: not implemented"; return }

func base128IntLength(n int64) int { _ = "STUB: not implemented"; return 0 }

func appendBase128Int(dst []byte, n int64) []byte { _ = "STUB: not implemented"; return nil }

func makeBigInt(n *big.Int, fieldName string) (encoder, error) {
	_ = "STUB: not implemented"
	return *new(encoder), nil
}

// A negative number has to be converted to two's-complement
// form. So we'll invert and subtract 1. If the
// most-significant-bit isn't set then we'll need to pad the
// beginning with 0xff in order to keep the number negative.

// Zero is written as a single 0 zero rather than no bytes.

// We'll have to pad this with 0x00 in order to stop it
// looking like a negative number.

func appendLength(dst []byte, i int) []byte { _ = "STUB: not implemented"; return nil }

func lengthLength(i int) (numBytes int) { _ = "STUB: not implemented"; return 0 }

func appendTagAndLength(dst []byte, t tagAndLength) []byte { _ = "STUB: not implemented"; return nil }

type bitStringEncoder BitString

func (b bitStringEncoder) Len() int { _ = "STUB: not implemented"; return 0 }

func (b bitStringEncoder) Encode(dst []byte) { _ = "STUB: not implemented"; return }

type oidEncoder []int

func (oid oidEncoder) Len() int { _ = "STUB: not implemented"; return 0 }

func (oid oidEncoder) Encode(dst []byte) { _ = "STUB: not implemented"; return }

func makeObjectIdentifier(oid []int, fieldName string) (e encoder, err error) {
	_ = "STUB: not implemented"
	return *new(encoder), nil
}

func makePrintableString(s, fieldName string) (e encoder, err error) {
	_ = "STUB: not implemented"
	return *new(encoder), nil
}

// The asterisk is often used in PrintableString, even though
// it is invalid. If a PrintableString was specifically
// requested then the asterisk is permitted by this code.
// Ampersand is allowed in parsing due a handful of CA
// certificates, however when making new certificates
// it is rejected.

func makeIA5String(s, fieldName string) (e encoder, err error) {
	_ = "STUB: not implemented"
	return *new(encoder), nil
}

func makeNumericString(s string, fieldName string) (e encoder, err error) {
	_ = "STUB: not implemented"
	return *new(encoder), nil
}

func makeUTF8String(s string) encoder { _ = "STUB: not implemented"; return *new(encoder) }

func appendTwoDigits(dst []byte, v int) []byte { _ = "STUB: not implemented"; return nil }

func appendFourDigits(dst []byte, v int) []byte { _ = "STUB: not implemented"; return nil }

func outsideUTCRange(t time.Time) bool { _ = "STUB: not implemented"; return false }

func makeUTCTime(t time.Time, fieldName string) (e encoder, err error) {
	_ = "STUB: not implemented"
	return *new(encoder), nil
}

func makeGeneralizedTime(t time.Time, fieldName string) (e encoder, err error) {
	_ = "STUB: not implemented"
	return *new(encoder), nil
}

func appendUTCTime(dst []byte, t time.Time, fieldName string) (ret []byte, err error) {
	_ = "STUB: not implemented"
	return nil, nil
}

func appendGeneralizedTime(dst []byte, t time.Time, fieldName string) (ret []byte, err error) {
	_ = "STUB: not implemented"
	return nil, nil
}

func appendTimeCommon(dst []byte, t time.Time) []byte { _ = "STUB: not implemented"; return nil }

func stripTagAndLength(in []byte) []byte { _ = "STUB: not implemented"; return nil }

func makeBody(value reflect.Value, params fieldParameters) (e encoder, err error) {
	_ = "STUB: not implemented"
	return *new(encoder), nil
}

// If the first element of the structure is a non-empty
// RawContents, then we don't bother serializing the rest.

/* The RawContents will contain the tag and
 * length fields but we'll also be writing
 * those ourselves, so we strip them out of
 * bytes */

func makeField(v reflect.Value, params fieldParameters) (e encoder, err error) {
	_ = "STUB: not implemented"
	return *new(encoder), nil
}

// If the field is an interface{} then recurse into it.

// If no default value is given then the zero value for the type is
// assumed to be the default value. This isn't obviously the correct
// behavior, but it's what Go has traditionally done.

// This is a string without an explicit string type. We'll use
// a PrintableString if the character set in the string is
// sufficiently limited, otherwise we'll use a UTF8String.

// implicit tag.

// Marshal returns the ASN.1 encoding of val.
//
// In addition to the struct tags recognised by Unmarshal, the following can be
// used:
//
//	ia5:         causes strings to be marshaled as ASN.1, IA5String values
//	omitempty:   causes empty slices to be skipped
//	printable:   causes strings to be marshaled as ASN.1, PrintableString values
//	utf8:        causes strings to be marshaled as ASN.1, UTF8String values
//	utc:         causes time.Time to be marshaled as ASN.1, UTCTime values
//	generalized: causes time.Time to be marshaled as ASN.1, GeneralizedTime values
func Marshal(val interface{}) ([]byte, error) { _ = "STUB: not implemented"; return nil, nil }

// MarshalWithParams allows field parameters to be specified for the
// top-level element. The form of the params is the same as the field tags.
func MarshalWithParams(val interface{}, params string) ([]byte, error) {
	_ = "STUB: not implemented"
	return nil, nil
}
