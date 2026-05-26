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
	"github.com/google/certificate-transparency-go/x509"
	"github.com/spf13/cobra"
)

var (
	getFirst int64
	getLast  int64
	chainOut bool
	textOut  bool
)

func init() {
	cmd := cobra.Command{
		Use:     fmt.Sprintf("get-entries %s --first=idx [--last=idx]", connectionFlags),
		Aliases: []string{"getentries", "entries"},
		Short:   "Fetch a range of entries in the log",
		Args:    cobra.MaximumNArgs(0),
		Run: func(cmd *cobra.Command, _ []string) {
			runGetEntries(cmd.Context())
		},
	}
	cmd.Flags().Int64Var(&getFirst, "first", -1, "First entry to get")
	cmd.Flags().Int64Var(&getLast, "last", -1, "Last entry to get")
	cmd.Flags().BoolVar(&chainOut, "chain", false, "Display entire certificate chain")
	cmd.Flags().BoolVar(&textOut, "text", true, "Display certificates as text")
	rootCmd.AddCommand(&cmd)
}

// runGetEntries runs the get-entries command.
func runGetEntries(ctx context.Context) { _ = "STUB: not implemented"; return }

func showRawLogEntry(rle *ct.RawLogEntry) { _ = "STUB: not implemented"; return }

// As-submitted: with signature and poison.

func showRawCert(cert ct.ASN1Cert) { _ = "STUB: not implemented"; return }

func showParsedCert(cert *x509.Certificate) { _ = "STUB: not implemented"; return }

func showPEMData(data []byte) { _ = "STUB: not implemented"; return }
