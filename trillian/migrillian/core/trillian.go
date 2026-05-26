// Copyright 2018 Google LLC. All Rights Reserved.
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

package core

import (
	"context"
	"errors"

	ct "github.com/google/certificate-transparency-go"
	"github.com/google/certificate-transparency-go/scanner"
	"github.com/google/certificate-transparency-go/trillian/migrillian/configpb"
	"github.com/google/trillian"
)

var errRetry = errors.New("retry")

// PreorderedLogClient is a means of communicating with a single Trillian
// pre-ordered log tree.
type PreorderedLogClient struct {
	cli    trillian.TrillianLogClient
	treeID int64
	idFunc func(int64, *ct.RawLogEntry) []byte
	prefix string // TODO(pavelkalinnikov): Get rid of this.
}

// NewPreorderedLogClient creates and initializes a pre-ordered log client.
func NewPreorderedLogClient(
	cli trillian.TrillianLogClient,
	tree *trillian.Tree,
	idFuncType configpb.IdentityFunction,
	prefix string,
) (*PreorderedLogClient, error) {
	_ = "STUB: not implemented"
	return nil, nil
}

// getRoot returns the current root of the Trillian tree.
func (c *PreorderedLogClient) getRoot(ctx context.Context) (uint64, []byte, error) {
	_ = "STUB: not implemented"
	return 0, nil, nil
}

// addSequencedLeaves converts a batch of CT log entries into Trillian log
// leaves and submits them to Trillian via AddSequencedLeaves API.
//
// If and while Trillian returns "quota exceeded" errors, the function will
// retry the request with a limited exponential back-off.
//
// Returns an error if Trillian replies with a severe/unknown error.
func (c *PreorderedLogClient) addSequencedLeaves(ctx context.Context, b *scanner.EntryBatch) error {
	_ = "STUB: not implemented"
	// TODO(pavelkalinnikov): Verify range inclusion against the remote STH.
	return nil
}

// TODO(pavelkalinnikov): Make this strategy configurable.

// There was (probably) a quota error.

// TODO(pavelkalinnikov): Check rsp.Results statuses.

// There was another (probably serious) error.
// Stop backing off, and return err as is below.

// Return the more specific error if available

// Return the timeout, or nil on success

func (c *PreorderedLogClient) buildLogLeaf(index int64, entry *ct.LeafEntry) (*trillian.LogLeaf, error) {
	_ = "STUB: not implemented"
	return nil, nil
}

// Don't return on x509 parsing errors because we want to migrate this log
// entry as is. But log the error so that it can be flagged by monitoring.

// TODO(pavelkalinnikov): Verify cert chain if error is nil or non-fatal.

func idHashCertData(_ int64, entry *ct.RawLogEntry) []byte { _ = "STUB: not implemented"; return nil }

func idHashLeafIndex(index int64, _ *ct.RawLogEntry) []byte { _ = "STUB: not implemented"; return nil }
