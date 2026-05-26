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
	"github.com/google/certificate-transparency-go/x509"
)

type errorType int

// FixError types
const (
	None errorType = iota
	ParseFailure
	CannotFetchURL
	FixFailed
	LogPostFailed // Posting to log failed
	VerifyFailed
)

// FixError is the struct with which errors in the fixing process are reported
type FixError struct {
	Type  errorType
	Cert  *x509.Certificate   // The supplied leaf certificate
	Chain []*x509.Certificate // The supplied chain
	URL   string              // URL, if a URL is involved
	Bad   []byte              // The offending certificate bytes, if applicable
	Error error               // The error
}

// Equal tests whether this FixError is equal to another given FixError
func (e FixError) Equal(f *FixError) bool { _ = "STUB: not implemented"; return false }

// Check Cert equality

// Check Chain equality

// Check Error equality

// TypeString returns a string describing e.Type
func (e FixError) TypeString() string { _ = "STUB: not implemented"; return "" }

// String converts an error to a (mostly) human readable string
func (e FixError) String() string { _ = "STUB: not implemented"; return "" }

// MarshalJSON converts a FixError to JSON
func (e FixError) MarshalJSON() ([]byte, error) { _ = "STUB: not implemented"; return nil, nil }

// UnmarshalJSON converts the JSON representation of a FixError back to a FixError
func UnmarshalJSON(b []byte) (*FixError, error) { _ = "STUB: not implemented"; return nil, nil }

func dumpChainPEM(chain []*x509.Certificate) string { _ = "STUB: not implemented"; return "" }

func dumpPEM(cert []byte) string { _ = "STUB: not implemented"; return "" }
