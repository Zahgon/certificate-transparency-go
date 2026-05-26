// Copyright 2018 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package x509

import (
	"crypto/elliptic"
	"sync"
)

// This file holds ECC curves that are not supported by the main Go crypto/elliptic
// library, but which have been observed in certificates in the wild.

var initonce sync.Once
var p192r1 *elliptic.CurveParams

func initAllCurves() { _ = "STUB: not implemented"; return }

func initSECP192R1() {
	_ = "STUB: not implemented"
	// See SEC-2, section 2.2.2
	return
}

func secp192r1() elliptic.Curve { _ = "STUB: not implemented"; return *new(elliptic.Curve) }
