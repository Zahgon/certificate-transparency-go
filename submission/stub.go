// Copyright 2019 Google LLC. All Rights Reserved.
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

package submission

import (
	"context"

	ct "github.com/google/certificate-transparency-go"
	"github.com/google/certificate-transparency-go/client"
	"github.com/google/certificate-transparency-go/loglist3"
)

type rootInfo struct {
	raw      []byte
	filename string
}

// Stub for AddLogCLient interface
type stubLogClient struct {
	logURL     string
	rootsCerts map[string][]rootInfo
}

func (m stubLogClient) AddChain(ctx context.Context, chain []ct.ASN1Cert) (*ct.SignedCertificateTimestamp, error) {
	_ = "STUB: not implemented"
	return nil, nil
}

func (m stubLogClient) AddPreChain(ctx context.Context, chain []ct.ASN1Cert) (*ct.SignedCertificateTimestamp, error) {
	_ = "STUB: not implemented"
	return nil, nil
}

func (m stubLogClient) GetAcceptedRoots(ctx context.Context) ([]ct.ASN1Cert, error) {
	_ = "STUB: not implemented"
	return nil, nil
}

// readCertFile returns the first certificate it finds in file provided.
func readCertFile(filename string) []byte { _ = "STUB: not implemented"; return nil }

// TestSCT builds a mock SCT for given logURL.
func testSCT(logURL string) *ct.SignedCertificateTimestamp { _ = "STUB: not implemented"; return nil }

func newRootedStubLogClient(log *loglist3.Log, rCerts map[string][]rootInfo) (client.AddLogClient, error) {
	_ = "STUB: not implemented"
	return *new(client.AddLogClient), nil
}

func newEmptyStubLogClient(log *loglist3.Log) (client.AddLogClient, error) {
	_ = "STUB: not implemented"
	return *new(client.AddLogClient), nil
}

// NewStubLogClient is builder for log-client stubs. Used for dry-runs and
// testing.
func NewStubLogClient(log *loglist3.Log) (client.AddLogClient, error) {
	_ = "STUB: not implemented"
	return *new(client.AddLogClient), nil
}
