// Copyright 2017 Google LLC. All Rights Reserved.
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

package integration

import (
	"context"
	"crypto/sha256"
	"sync"
	"time"

	"github.com/google/certificate-transparency-go/client"
	"github.com/google/certificate-transparency-go/trillian/ctfe"
	"github.com/google/certificate-transparency-go/trillian/ctfe/configpb"
	"github.com/google/trillian/monitoring"
	"github.com/transparency-dev/merkle"

	ct "github.com/google/certificate-transparency-go"
)

const (
	// How many STHs and SCTs to hold on to.
	sthCount = 10
	sctCount = 10

	// How far beyond current tree size to request for invalid requests.
	invalidStretch = int64(1000000000)
)

var (
	// Metrics are all per-log (label "logid"), but may also be
	// per-entrypoint (label "ep") or per-return-code (label "rc").
	once        sync.Once
	reqs        monitoring.Counter   // logid, ep => value
	errs        monitoring.Counter   // logid, ep => value
	rsps        monitoring.Counter   // logid, ep, rc => value
	rspLatency  monitoring.Histogram // logid, ep, rc => values
	invalidReqs monitoring.Counter   // logid, ep => value
)

// setupMetrics initializes all the exported metrics.
func setupMetrics(mf monitoring.MetricFactory) { _ = "STUB: not implemented"; return }

// errSkip indicates that a test operation should be skipped.
type errSkip struct{}

func (e errSkip) Error() string { _ = "STUB: not implemented"; return "" }

// Choice represents a random decision about a hammer operation.
type Choice string

// Constants for per-operation choices.
const (
	ParamTooBig    = Choice("ParamTooBig")
	Param2TooBig   = Choice("Param2TooBig")
	ParamNegative  = Choice("ParamNegative")
	ParamInvalid   = Choice("ParamInvalid")
	ParamsInverted = Choice("ParamsInverted")
	InvalidBase64  = Choice("InvalidBase64")
	EmptyChain     = Choice("EmptyChain")
	CertNotPrecert = Choice("CertNotPrecert")
	PrecertNotCert = Choice("PrecertNotCert")
	NoChainToRoot  = Choice("NoChainToRoot")
	UnparsableCert = Choice("UnparsableCert")
	NewCert        = Choice("NewCert")
	LastCert       = Choice("LastCert")
	FirstCert      = Choice("FirstCert")
)

// Limiter is an interface to allow different rate limiters to be used with the
// hammer.
type Limiter interface {
	Wait(context.Context) error
}

type unLimited struct{}

func (u unLimited) Wait(ctx context.Context) error {
	_ = "STUB: not implemented"

	// HammerConfig provides configuration for a stress/load test.
	return nil
}

type HammerConfig struct {
	// Configuration for the log.
	LogCfg *configpb.LogConfig
	// How to create process-wide metrics.
	MetricFactory monitoring.MetricFactory
	// Maximum merge delay.
	MMD time.Duration
	// Certificate chain generator.
	ChainGenerator ChainGenerator
	// ClientPool provides the clients used to make requests.
	ClientPool ClientPool
	// Bias values to favor particular log operations.
	EPBias HammerBias
	// Range of how many entries to get.
	MinGetEntries, MaxGetEntries int
	// OversizedGetEntries governs whether get-entries requests that go beyond the
	// current tree size are allowed (with a truncated response expected).
	OversizedGetEntries bool
	// Number of operations to perform.
	Operations uint64
	// Rate limiter
	Limiter Limiter
	// MaxParallelChains sets the upper limit for the number of parallel
	// add-*-chain requests to make when the biasing model says to perform an add.
	MaxParallelChains int
	// EmitInterval defines how frequently stats are logged.
	EmitInterval time.Duration
	// IgnoreErrors controls whether a hammer run fails immediately on any error.
	IgnoreErrors bool
	// MaxRetryDuration governs how long to keep retrying when IgnoreErrors is true.
	MaxRetryDuration time.Duration
	// RequestDeadline indicates the deadline to set on each request to the log.
	RequestDeadline time.Duration
	// DuplicateChance sets the probability of attempting to add a duplicate when
	// calling add[-pre]-chain (as the N in 1-in-N). Set to 0 to disable sending
	// duplicates.
	DuplicateChance int
	// StrictSTHConsistencySize if set to true will cause Hammer to only request
	// STH consistency proofs between tree sizes for which it's seen valid STHs.
	// If set to false, Hammer will request a consistency proof between the
	// current tree size, and a random smaller size greater than zero.
	StrictSTHConsistencySize bool
}

// HammerBias indicates the bias for selecting different log operations.
type HammerBias struct {
	Bias  map[ctfe.EntrypointName]int
	total int
	// InvalidChance gives the odds of performing an invalid operation, as the N in 1-in-N.
	InvalidChance map[ctfe.EntrypointName]int
}

// Choose randomly picks an operation to perform according to the biases.
func (hb HammerBias) Choose() ctfe.EntrypointName {
	_ = "STUB: not implemented"
	return *new(ctfe.EntrypointName)
}

// Invalid randomly chooses whether an operation should be invalid.
func (hb HammerBias) Invalid(ep ctfe.EntrypointName) bool { _ = "STUB: not implemented"; return false }

type submittedCert struct {
	leafData    []byte
	leafHash    [sha256.Size]byte
	sct         *ct.SignedCertificateTimestamp
	integrateBy time.Time
	precert     bool
}

// pendingCerts holds certificates that have been submitted that we want
// to check inclusion proofs for.  The array is ordered from oldest to
// most recent, but new entries are only appended when enough time has
// passed since the last append, so the SCTs that get checked are spread
// out across the MMD period.
type pendingCerts struct {
	mu    sync.Mutex
	certs [sctCount]*submittedCert
}

func (pc *pendingCerts) empty() bool { _ = "STUB: not implemented"; return false }

// tryAppendCert locks mu, checks whether it's possible to append the cert, and
// appends it if so.
func (pc *pendingCerts) tryAppendCert(now time.Time, mmd time.Duration, submitted *submittedCert) {
	_ = "STUB: not implemented"
	return
}

// canAppend checks whether a pending cert can be appended.
// It must be called with mu locked.
func (pc *pendingCerts) canAppend(now time.Time, mmd time.Duration) bool {
	_ = "STUB: not implemented"
	return false
}

// full already

// nothing yet

// Only allow append if enough time has passed, namely MMD/#savedSCTs.

// oldestIfMMDPassed returns the oldest submitted certificate if the maximum
// merge delay has passed, i.e. it is expected to be integrated as of now.  This
// function locks mu.
func (pc *pendingCerts) oldestIfMMDPassed(now time.Time) *submittedCert {
	_ = "STUB: not implemented"
	return nil
}

// Oldest cert not due to be integrated yet, so neither will any others.

// dropOldest removes the oldest submitted certificate.
func (pc *pendingCerts) dropOldest() { _ = "STUB: not implemented"; return }

// Can pop the oldest cert and shuffle the others along, which make room for
// another cert to be stored.

// hammerState tracks the operations that have been performed during a test run, including
// earlier SCTs/STHs for later checking.
type hammerState struct {
	cfg *HammerConfig

	// Store the first submitted and the most recently submitted [pre-]chain,
	// to allow submission of both old and new duplicates.
	chainMu                     sync.Mutex
	firstChain, lastChain       []ct.ASN1Cert
	firstChainIntegrated        time.Time
	firstPreChain, lastPreChain []ct.ASN1Cert
	firstPreChainIntegrated     time.Time
	firstTBS, lastTBS           []byte

	mu sync.RWMutex
	// STHs are arranged from later to earlier (so [0] is the most recent), and the
	// discovery of new STHs will push older ones off the end.
	sth [sthCount]*ct.SignedTreeHead
	// Submitted certs also run from later to earlier, but the discovery of new SCTs
	// does not affect the existing contents of the array, so if the array is full it
	// keeps the same elements.  Instead, the oldest entry is removed (and a space
	// created) when we are able to get an inclusion proof for it.
	pending pendingCerts
	// Operations that are required to fix dependencies.
	nextOp []ctfe.EntrypointName

	hasher merkle.LogHasher
}

func newHammerState(cfg *HammerConfig) (*hammerState, error) {
	_ = "STUB: not implemented"
	return nil, nil
}

func (s *hammerState) client() *client.LogClient { _ = "STUB: not implemented"; return nil }

func (s *hammerState) lastTreeSize() uint64 { _ = "STUB: not implemented"; return 0 }

func (s *hammerState) needOps(ops ...ctfe.EntrypointName) { _ = "STUB: not implemented"; return }

// addMultiple calls the passed in function a random number
// (1 <= n < MaxParallelChains) of times.
// The first of any errors returned by calls to addOne will be returned by this function.
func (s *hammerState) addMultiple(ctx context.Context, addOne func(context.Context) error) error {
	_ = "STUB: not implemented"
	return nil
}

func (s *hammerState) getChain() (Choice, []ct.ASN1Cert, error) {
	_ = "STUB: not implemented"
	return *new(Choice), nil, nil
}

// Override choice if necessary

func (s *hammerState) addChain(ctx context.Context) error { _ = "STUB: not implemented"; return nil }

// Calculate leaf hash =  SHA256(0x00 | tls-encode(MerkleTreeLeaf))

func (s *hammerState) addChainInvalid(ctx context.Context) error {
	_ = "STUB: not implemented"
	return nil
}

// Drop the intermediate (chain[1]).

// Remove the initial ASN.1 SEQUENCE type byte (0x30) to make an unparsable cert.

// chooseCertToAdd determines whether to add a new or pre-existing cert.
func (s *hammerState) chooseCertToAdd() Choice { _ = "STUB: not implemented"; return *new(Choice) }

// TODO(drysdale): restore LastCert as an option

func (s *hammerState) getPreChain() (Choice, []ct.ASN1Cert, []byte, error) {
	_ = "STUB: not implemented"
	return *new(Choice), nil, nil, nil
}

// Override choice if necessary

func (s *hammerState) addPreChain(ctx context.Context) error { _ = "STUB: not implemented"; return nil }

// Calculate leaf hash =  SHA256(0x00 | tls-encode(MerkleTreeLeaf))

func (s *hammerState) addPreChainInvalid(ctx context.Context) error {
	_ = "STUB: not implemented"
	return nil
}

// Drop the intermediate (prechain[1]).

// Remove the initial ASN.1 SEQUENCE type byte (0x30) to make an unparsable cert.

func (s *hammerState) getSTH(ctx context.Context) error {
	_ = "STUB: not implemented"
	// Shuffle earlier STHs along.
	return nil
}

// chooseSTHs gets the current STH, and also picks an earlier STH.
func (s *hammerState) chooseSTHs(ctx context.Context) (*ct.SignedTreeHead, *ct.SignedTreeHead, error) {
	_ = "STUB: not implemented"
	// Get current size, and pick an earlier size
	return nil, nil, nil
}

func (s *hammerState) getSTHConsistency(ctx context.Context) error {
	_ = "STUB: not implemented"
	return nil
}

// bail on actual errors

// If we're being asked to skip, it's because we don't have an earlier STH,
// if the config says we must only use "known" STHs then we'll have to wait
// until we get a larger STH.

// Otherwise, let's use our imagination and make one up, if possible...

func (s *hammerState) getSTHConsistencyInvalid(ctx context.Context) error {
	_ = "STUB: not implemented"
	return nil
}

// Need to use lower-level API to be able to use invalid parameters

func (s *hammerState) getProofByHash(ctx context.Context) error {
	_ = "STUB: not implemented"
	return nil
}

// No SCT that is guaranteed to be integrated, so move on.

// Get an STH that should include this submitted [pre-]cert.

// Get and check an inclusion proof.

func (s *hammerState) getProofByHashInvalid(ctx context.Context) error {
	_ = "STUB: not implemented"
	return nil
}

// Hash too short

func (s *hammerState) getEntries(ctx context.Context) error { _ = "STUB: not implemented"; return nil }

// Entry indices are zero-based, and may or may not be allowed to extend
// beyond current tree size (RFC 6962 s4.6).

func (s *hammerState) getEntriesInvalid(ctx context.Context) error {
	_ = "STUB: not implemented"
	return nil
}

func (s *hammerState) getRoots(ctx context.Context) error { _ = "STUB: not implemented"; return nil }

func sthSize(sth *ct.SignedTreeHead) string { _ = "STUB: not implemented"; return "" }

func (s *hammerState) label() string { _ = "STUB: not implemented"; return "" }

func (s *hammerState) String() string { _ = "STUB: not implemented"; return "" }

func (s *hammerState) performOp(ctx context.Context, ep ctfe.EntrypointName) (int, error) {
	_ = "STUB: not implemented"
	return 0, nil
}

func (s *hammerState) performInvalidOp(ctx context.Context, ep ctfe.EntrypointName) error {
	_ = "STUB: not implemented"
	return nil
}

func (s *hammerState) chooseOp() (ctfe.EntrypointName, bool) {
	_ = "STUB: not implemented"
	return *new(ctfe.EntrypointName), false
}

// Perform a random operation on the log, retrying if necessary. If non-empty, the
// returned entrypoint should be performed next to unblock dependencies.
func (s *hammerState) retryOneOp(ctx context.Context) error { _ = "STUB: not implemented"; return nil }

// checkCTConsistencyProof checks the given consistency proof.
func (s *hammerState) checkCTConsistencyProof(sth1, sth2 *ct.SignedTreeHead, pf [][]byte) error {
	_ = "STUB: not implemented"
	return nil
}

// HammerCTLog performs load/stress operations according to given config.
func HammerCTLog(ctx context.Context, cfg HammerConfig) error {
	_ = "STUB: not implemented"
	return nil
}

// Terminate from the loop if the context is cancelled.
