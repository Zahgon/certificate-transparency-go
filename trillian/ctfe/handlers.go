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

package ctfe

import (
	"context"
	"crypto"
	"flag"
	"net/http"
	"sync"
	"time"

	"github.com/google/certificate-transparency-go/asn1"
	"github.com/google/certificate-transparency-go/trillian/util"
	"github.com/google/certificate-transparency-go/x509"
	"github.com/google/certificate-transparency-go/x509util"
	"github.com/google/trillian"
	"github.com/google/trillian/monitoring"

	ct "github.com/google/certificate-transparency-go"
)

var (
	alignGetEntries   = flag.Bool("align_getentries", true, "Enable get-entries request alignment")
	getEntriesMetrics = flag.Bool("getentries_metrics", false, "Export get-entries distribution metrics")
	emitProxyHeaders  = flag.Bool("emit_proxy_headers", false, "Set internal X-CTFE-* HTTP response headers for proxy consumption")
)

const (
	// HTTP Cache-Control header
	cacheControlHeader = "Cache-Control"
	// Value for Cache-Control header when response contains immutable data, i.e. entries or proofs. Allows the response to be cached for 1 day.
	cacheControlImmutable = "public, max-age=86400"
	// Value for Cache-Control header when response contains immutable but partial data, i.e. fewer entries than requested. Allows the response to be cached for 1 minute.
	cacheControlPartial = "public, max-age=60"
	// HTTP content type header
	contentTypeHeader string = "Content-Type"
	// MIME content type for JSON
	contentTypeJSON string = "application/json"
	// The name of the JSON response map key in get-roots responses
	jsonMapKeyCertificates string = "certificates"
	// The name of the get-entries start parameter
	getEntriesParamStart = "start"
	// The name of the get-entries end parameter
	getEntriesParamEnd = "end"
	// The name of the get-proof-by-hash parameter
	getProofParamHash = "hash"
	// The name of the get-proof-by-hash tree size parameter
	getProofParamTreeSize = "tree_size"
	// The name of the get-sth-consistency first snapshot param
	getSTHConsistencyParamFirst = "first"
	// The name of the get-sth-consistency second snapshot param
	getSTHConsistencyParamSecond = "second"
	// The name of the get-entry-and-proof index parameter
	getEntryAndProofParamLeafIndex = "leaf_index"
	// The name of the get-entry-and-proof tree size parameter
	getEntryAndProofParamTreeSize = "tree_size"
)

var (
	// MaxGetEntriesAllowed is the number of entries we allow in a get-entries request
	MaxGetEntriesAllowed int64 = 1000

	// Use an explicitly empty slice for empty proofs so it gets JSON-encoded as
	// '[]' rather than 'null'.
	emptyProof = make([][]byte, 0)
)

// EntrypointName identifies a CT entrypoint as defined in section 4 of RFC 6962.
type EntrypointName string

// Constants for entrypoint names, as exposed in statistics/logging.
const (
	AddChainName          = EntrypointName("AddChain")
	AddPreChainName       = EntrypointName("AddPreChain")
	GetSTHName            = EntrypointName("GetSTH")
	GetSTHConsistencyName = EntrypointName("GetSTHConsistency")
	GetProofByHashName    = EntrypointName("GetProofByHash")
	GetEntriesName        = EntrypointName("GetEntries")
	GetRootsName          = EntrypointName("GetRoots")
	GetEntryAndProofName  = EntrypointName("GetEntryAndProof")
	LogV3JSONName         = EntrypointName("LogV3JSON")
)

var (
	// Metrics are all per-log (label "logid"), but may also be
	// per-entrypoint (label "ep") or per-return-code (label "rc").
	once                       sync.Once
	knownLogs                  monitoring.Gauge     // logid => value (always 1.0)
	isMirrorLog                monitoring.Gauge     // logid => value (either 0.0 or 1.0)
	maxMergeDelay              monitoring.Gauge     // logid => value
	expMergeDelay              monitoring.Gauge     // logid => value
	lastSCTTimestamp           monitoring.Gauge     // logid => value
	lastSTHTimestamp           monitoring.Gauge     // logid => value
	lastSTHTreeSize            monitoring.Gauge     // logid => value
	frozenSTHTimestamp         monitoring.Gauge     // logid => value
	reqsCounter                monitoring.Counter   // logid, ep => value
	rspsCounter                monitoring.Counter   // logid, ep, rc => value
	rspLatency                 monitoring.Histogram // logid, ep, rc => value
	alignedGetEntries          monitoring.Counter   // logid, aligned => count
	getEntriesStartPercentiles monitoring.Histogram // logid => percentile
)

// setupMetrics initializes all the exported metrics.
func setupMetrics(mf monitoring.MetricFactory) { _ = "STUB: not implemented"; return }

// Entrypoints is a list of entrypoint names as exposed in statistics/logging.
var Entrypoints = []EntrypointName{AddChainName, AddPreChainName, GetSTHName, GetSTHConsistencyName, GetProofByHashName, GetEntriesName, GetRootsName, GetEntryAndProofName, LogV3JSONName}

// PathHandlers maps from a path to the relevant AppHandler instance.
type PathHandlers map[string]AppHandler

// AppHandler holds a logInfo and a handler function that uses it, and is
// an implementation of the http.Handler interface.
type AppHandler struct {
	Info    *logInfo
	Handler func(context.Context, *logInfo, http.ResponseWriter, *http.Request) (int, error)
	Name    EntrypointName
	Method  string // http.MethodGet or http.MethodPost
}

// ServeHTTP for an AppHandler invokes the underlying handler function but
// does additional common error and stats processing.
func (a AppHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	_ = "STUB: not implemented"
	return
}

// For GET requests all params come as form encoded so we might as well parse them now.
// POSTs will decode the raw request body as JSON later.

// Many/most of the handlers forward the request on to the Log RPC server; impose a deadline
// on this onward request.

// Additional check, for consistency the handler must return an error for non-200 st

// CertValidationOpts contains various parameters for certificate chain validation
type CertValidationOpts struct {
	// trustedRoots is a pool of certificates that defines the roots the CT log will accept
	trustedRoots *x509util.PEMCertPool
	// currentTime is the time used for checking a certificate's validity period
	// against. If it's zero then time.Now() is used. Only for testing.
	currentTime time.Time
	// rejectExpired indicates that expired certificates will be rejected.
	rejectExpired bool
	// rejectUnexpired indicates that certificates that are currently valid or not yet valid will be rejected.
	rejectUnexpired bool
	// notAfterStart is the earliest notAfter date which will be accepted.
	// nil means no lower bound on the accepted range.
	notAfterStart *time.Time
	// notAfterLimit defines the cut off point of notAfter dates - only notAfter
	// dates strictly *before* notAfterLimit will be accepted.
	// nil means no upper bound on the accepted range.
	notAfterLimit *time.Time
	// acceptOnlyCA will reject any certificate without the CA bit set.
	acceptOnlyCA bool
	// extKeyUsages contains the list of EKUs to use during chain verification
	extKeyUsages []x509.ExtKeyUsage
	// rejectExtIds contains a list of X.509 extension IDs to reject during chain verification.
	rejectExtIds []asn1.ObjectIdentifier
}

// NewCertValidationOpts builds validation options based on parameters.
func NewCertValidationOpts(trustedRoots *x509util.PEMCertPool, currentTime time.Time, rejectExpired bool, rejectUnexpired bool, notAfterStart *time.Time, notAfterLimit *time.Time, acceptOnlyCA bool, extKeyUsages []x509.ExtKeyUsage) CertValidationOpts {
	_ = "STUB: not implemented"
	return *new(CertValidationOpts)
}

type leafChainBuilder interface {
	BuildLogLeaf(ctx context.Context, chain []*x509.Certificate, logPrefix string, merkleLeaf *ct.MerkleTreeLeaf, isPrecert bool) (*trillian.LogLeaf, error)
	FixLogLeaf(ctx context.Context, leaf *trillian.LogLeaf) error
}

// logInfo holds information for a specific log instance.
type logInfo struct {
	// LogPrefix is a pre-formatted string identifying the log for diagnostics
	LogPrefix string
	// TimeSource is a util.TimeSource that can be injected for testing
	TimeSource util.TimeSource
	// RequestLog is a logger for various request / processing / response debug
	// information.
	RequestLog RequestLog

	// Instance-wide options
	instanceOpts InstanceOptions
	// logID is the tree ID that identifies this log in node storage
	logID int64
	// validationOpts contains the certificate chain validation parameters
	validationOpts CertValidationOpts
	// rpcClient is the client used to communicate with the Trillian backend
	rpcClient trillian.TrillianLogClient
	// signer signs objects (e.g. STHs, SCTs) for regular logs
	signer crypto.Signer
	// sthGetter provides STHs for the log
	sthGetter STHGetter
	// issuanceChainService provides the issuance chain add and get operations
	issuanceChainService leafChainBuilder
}

// newLogInfo creates a new instance of logInfo.
func newLogInfo(
	instanceOpts InstanceOptions,
	validationOpts CertValidationOpts,
	signer crypto.Signer,
	timeSource util.TimeSource,
	issuanceChainService leafChainBuilder,
) *logInfo {
	_ = "STUB: not implemented"
	return nil
}

// Handlers returns a map from URL paths (with the given prefix) and AppHandler instances
// to handle those entrypoints.
func (li *logInfo) Handlers(prefix string) PathHandlers {
	_ = "STUB: not implemented"
	return *new(PathHandlers)
}

// Bind the logInfo instance to give an AppHandler instance for each endpoint.

// Remove endpoints not provided by readonly logs and mirrors.

// SendHTTPError generates a custom error page to give more information on why something didn't work
func (li *logInfo) SendHTTPError(w http.ResponseWriter, statusCode int, err error) {
	_ = "STUB: not implemented"
	return
}

// getSTH returns the current STH as known to the STH getter, and updates tree
// size / timestamp metrics correspondingly.
func (li *logInfo) getSTH(ctx context.Context) (*ct.SignedTreeHead, error) {
	_ = "STUB: not implemented"
	return nil, nil
}

func (li *logInfo) buildLeaf(ctx context.Context, chain []*x509.Certificate, merkleLeaf *ct.MerkleTreeLeaf, isPrecert bool) (*trillian.LogLeaf, error) {
	_ = "STUB: not implemented"
	return nil, nil
}

// ParseBodyAsJSONChain tries to extract cert-chain out of request.
func ParseBodyAsJSONChain(r *http.Request) (ct.AddChainRequest, error) {
	_ = "STUB: not implemented"
	return *new(ct.AddChainRequest), nil
}

// The cert chain is not allowed to be empty. We'll defer other validation for later

// appendUserCharge adds the specified user to the passed in ChargeTo and
// and returns the result.
// If the passed-in ChargeTo is nil, then a new one is created with the passed
// in user and returned.
func appendUserCharge(a *trillian.ChargeTo, user string) *trillian.ChargeTo {
	_ = "STUB: not implemented"
	return nil
}

// chargeUser returns a trillian.ChargeTo containing an ID for the remote User,
// or nil if instanceOpts does not have a RemoteQuotaUser function set.
func (li *logInfo) chargeUser(r *http.Request) *trillian.ChargeTo {
	_ = "STUB: not implemented"
	return nil
}

// addChainInternal is called by add-chain and add-pre-chain as the logic involved in
// processing these requests is almost identical
func addChainInternal(ctx context.Context, li *logInfo, w http.ResponseWriter, r *http.Request, isPrecert bool) (int, error) {
	_ = "STUB: not implemented"
	return 0, nil
}

// Check the contents of the request and convert to slice of certificates.

// Log the DERs now because they might not parse as valid X.509.

// Get the current time in the form used throughout RFC6962, namely milliseconds since Unix
// epoch, and use this throughout.

// Build the MerkleTreeLeaf that gets sent to the backend, and make a trillian.LogLeaf for it.

// Send the Merkle tree leaf on to the Log server.

// TODO(al): ignore pre-issuers? Probably doesn't matter

// Always use the returned leaf as the basis for an SCT.

// As the Log server has definitely got the Merkle tree leaf, we can
// generate an SCT and respond with it.

// We could possibly fail to issue the SCT after this but it's v. unlikely.

// reason is logged and http status is already set

func addChain(ctx context.Context, li *logInfo, w http.ResponseWriter, r *http.Request) (int, error) {
	_ = "STUB: not implemented"
	return 0, nil
}

func addPreChain(ctx context.Context, li *logInfo, w http.ResponseWriter, r *http.Request) (int, error) {
	_ = "STUB: not implemented"
	return 0, nil
}

func getSTH(ctx context.Context, li *logInfo, w http.ResponseWriter, r *http.Request) (int, error) {
	_ = "STUB: not implemented"
	return 0, nil
}

// writeSTH marshals the STH to JSON and writes it to HTTP response.
func writeSTH(sth *ct.SignedTreeHead, w http.ResponseWriter) error {
	_ = "STUB: not implemented"
	return nil
}

// Probably too late for this as headers might have been written but we
// don't know for sure.

// nolint:staticcheck
func getSTHConsistency(ctx context.Context, li *logInfo, w http.ResponseWriter, r *http.Request) (int, error) {
	_ = "STUB: not implemented"
	return 0, nil
}

// We can get here with a tree size too small to satisfy the proof.

// Additional sanity checks, none of the hashes in the returned path should be empty

// We got a valid response from the server. Marshal it as JSON and return it to the client

// Probably too late for this as headers might have been written but we don't know for sure

// nolint:staticcheck
func getProofByHash(ctx context.Context, li *logInfo, w http.ResponseWriter, r *http.Request) (int, error) {
	_ = "STUB: not implemented"
	// Accept any non empty hash that decodes from base64 and let the backend validate it further
	return 0, nil
}

// Per RFC 6962 section 4.5 the API returns a single proof. This should be the lowest leaf index
// Because we request order by sequence and we only passed one hash then the first result is
// the correct proof to return

// We could fail to get the proof because the tree size that the server has
// is not large enough.

// Additional sanity checks on the response.

// The backend returns the STH even when there is no proof, so explicitly
// map this to 4xx.

// All checks complete, marshal and return the response

// Probably too late for this as headers might have been written but we don't know for sure

// nolint:staticcheck
func getEntries(ctx context.Context, li *logInfo, w http.ResponseWriter, r *http.Request) (int, error) {
	_ = "STUB: not implemented"
	// The first job is to parse the params and make sure they're sensible. We just make
	// sure the range is valid. We don't do an extra roundtrip to get the current tree
	// size and prefer to let the backend handle this case
	return 0, nil
}

// Now make a request to the backend to get the relevant leaves

// If the returned tree is too small to contain any leaves return the 4xx
// explicitly here.

// Do some sanity checks on the result.

// Now we've checked the RPC response and it seems to be valid we need
// to serialize the leaves in JSON format for the HTTP response. Doing a
// round trip via the leaf deserializer gives us another chance to
// prevent bad / corrupt data from reaching the client.

// Probably too late for this as headers might have been written but we don't know for sure

// rpcGetLeavesByRange calls Trillian GetLeavesByRange RPC and fixes issuance chain in each log leaf if necessary.
func rpcGetLeavesByRange(ctx context.Context, li *logInfo, req *trillian.GetLeavesByRangeRequest) (*trillian.GetLeavesByRangeResponse, int, error) {
	_ = "STUB: not implemented"
	return nil, 0, nil
}

func getRoots(_ context.Context, li *logInfo, w http.ResponseWriter, _ *http.Request) (int, error) {
	_ = "STUB: not implemented"
	// Pull out the raw certificates from the parsed versions
	return 0, nil
}

// See RFC 6962 Section 4.8.
// nolint:staticcheck
func getEntryAndProof(ctx context.Context, li *logInfo, w http.ResponseWriter, r *http.Request) (int, error) {
	_ = "STUB: not implemented"
	// Ensure both numeric params are present and look reasonable.
	return 0, nil
}

// If tree size is not large enough return the 4xx here, would previously
// have come from the error status mapping above.

// Apply some checks that we got reasonable data from the backend

// Build and marshal the response to the client

// Probably too late for this as headers might have been written but we don't know for sure

// rpcGetEntryAndProof calls Trillian GetEntryAndProof RPC and fixes issuance chain in the log leaf if necessary.
func rpcGetEntryAndProof(ctx context.Context, li *logInfo, req *trillian.GetEntryAndProofRequest) (*trillian.GetEntryAndProofResponse, int, error) {
	_ = "STUB: not implemented"
	return nil, 0, nil
}

type temporalInterval struct {
	StartInclusive string `json:"start_inclusive"`
	EndExclusive   string `json:"end_exclusive"`
}

type logV3 struct {
	Key              string            `json:"key"`
	LogID            string            `json:"log_id"`
	MMD              int32             `json:"mmd"`
	TemporalInterval *temporalInterval `json:"temporal_interval,omitempty"`
	Url              string            `json:"url"`
}

// logV3JSON returns a JSON object containing information about the log instance, to help satisfy a requirement of the Chrome CT Log Policy.
func logV3JSON(_ context.Context, li *logInfo, w http.ResponseWriter, r *http.Request) (int, error) {
	_ = "STUB: not implemented"
	return 0, nil
}

// getRPCDeadlineTime calculates the future time an RPC should expire based on our config
func getRPCDeadlineTime(li *logInfo) time.Time { _ = "STUB: not implemented"; return *new(time.Time) }

// verifyAddChain is used by add-chain and add-pre-chain. It does the checks that the supplied
// cert is of the correct type and chains to a trusted root.
func verifyAddChain(li *logInfo, req ct.AddChainRequest, expectingPrecert bool) ([]*x509.Certificate, error) {
	_ = "STUB: not implemented"
	// We already checked that the chain is not empty so can move on to verification
	return nil, nil
}

// We rejected it because the cert failed checks or we could not find a path to a root etc.
// Lots of possible causes for errors

// The type of the leaf must match the one the handler expects

func rateLimitNonFreshSubmission(li *logInfo, leafCert *x509.Certificate) bool {
	_ = "STUB: not implemented"
	return false
}

// marshalAndWriteAddChainResponse is used by add-chain and add-pre-chain to create and write
// the JSON response to the client
func marshalAndWriteAddChainResponse(sct *ct.SignedCertificateTimestamp, signer crypto.Signer, w http.ResponseWriter) error {
	_ = "STUB: not implemented"
	return nil
}

func parseGetEntriesRange(r *http.Request, maxRange, logID int64) (int64, int64, error) {
	_ = "STUB: not implemented"
	return 0, 0, nil
}

// Truncate a "maximally sized" get-entries request at the next multiple
// of MaxGetEntriesAllowed.
// This is intended to coerce large runs of get-entries requests (e.g. by
// monitors/mirrors) into all requesting the same start/end ranges,
// thereby making the responses more readily cacheable.

func parseGetEntryAndProofParams(r *http.Request) (int64, int64, error) {
	_ = "STUB: not implemented"
	return 0, 0, nil
}

func parseGetSTHConsistencyRange(r *http.Request) (int64, int64, error) {
	_ = "STUB: not implemented"
	return 0, 0, nil
}

// marshalGetEntriesResponse does the conversion from the backend response to the one we need for
// an RFC compliant JSON response to the client.
func marshalGetEntriesResponse(li *logInfo, leaves []*trillian.LogLeaf) (ct.GetEntriesResponse, error) {
	_ = "STUB: not implemented"
	return *new(ct.GetEntriesResponse), nil
}

// We're only deserializing it to ensure it's valid, don't need the result. We still
// return the data if it fails to deserialize as otherwise the root hash could not
// be verified. However this indicates a potentially serious failure in log operation
// or data storage that should be investigated.

// checkAuditPath does a quick scan of the proof we got from the backend for consistency.
// All the hashes should be non zero length.
func checkAuditPath(path [][]byte) bool { _ = "STUB: not implemented"; return false }

func (li *logInfo) toHTTPStatus(err error) int { _ = "STUB: not implemented"; return 0 }

// recordStartPercent works out what percentage of the current log size an index corresponds to,
// and records this to the getEntriesStartPercentiles histogram.
func recordStartPercent(leafIndex int64, treeSize uint64, labelVals ...string) {
	_ = "STUB: not implemented"
	return
}
