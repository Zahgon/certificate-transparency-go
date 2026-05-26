// Copyright 2022 Google LLC. All Rights Reserved.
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

package cmd

import (
	"context"
	"fmt"

	ct "github.com/google/certificate-transparency-go"
	"github.com/google/certificate-transparency-go/client"
	"github.com/spf13/cobra"
)

var (
	leafHash   string
	certChain  string
	timestamp  int64
	treeSize   uint64
	extensions string
)

func init() {
	cmd := cobra.Command{
		Use:     fmt.Sprintf("get-inclusion-proof %s {--leaf_hash=hash | --cert_chain=file} [--timestamp=ts] [--size=N] [--extensions=exts]", connectionFlags),
		Aliases: []string{"getinclusionproof", "inclusion-proof", "inclusion"},
		Short:   "Fetch and verify the inclusion proof for an entry",
		Args:    cobra.MaximumNArgs(0),
		Run: func(cmd *cobra.Command, _ []string) {
			runGetInclusionProof(cmd.Context())
		},
	}
	cmd.Flags().StringVar(&leafHash, "leaf_hash", "", "Leaf hash to retrieve (as hex string or base64)")
	cmd.Flags().StringVar(&certChain, "cert_chain", "", "Name of file containing certificate chain as concatenated PEM files")
	cmd.Flags().Int64Var(&timestamp, "timestamp", 0, "Timestamp to use for inclusion checking")
	cmd.Flags().StringVar(&extensions, "extensions", "", "CT extensions in SCT (as hex string)")
	cmd.Flags().Uint64Var(&treeSize, "size", 0, "Tree size to query at")
	rootCmd.AddCommand(&cmd)
}

// runGetInclusionProof runs the get-inclusion-proof command.
func runGetInclusionProof(ctx context.Context) { _ = "STUB: not implemented"; return }

// Build a leaf hash from the chain and a timestamp.

// Use user-specified timestamp.

// Print a warning if this timestamp is still within the MMD window.

func getInclusionProofForHash(ctx context.Context, logClient client.CheckLogClient, hash []byte) {
	_ = "STUB: not implemented"
	return
}

// Display the inclusion proof.

// If we retrieved an STH we can verify the proof.

func chainFromFile(filename string) ([]ct.ASN1Cert, int64, []byte) {
	_ = "STUB: not implemented"
	return nil, 0, nil
}

// Also look for something like a text timestamp and a hex extensions
// for convenience.
