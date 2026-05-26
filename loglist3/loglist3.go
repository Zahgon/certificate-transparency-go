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

// Package loglist3 allows parsing and searching of the master CT Log list.
// It expects the log list to conform to the v3 schema.
package loglist3

import (
	"crypto"
	"crypto/sha256"
	"regexp"
	"time"
)

const (
	// LogListURL has the master URL for Google Chrome's log list.
	LogListURL = "https://www.gstatic.com/ct/log_list/v3/log_list.json"
	// LogListSignatureURL has the URL for the signature over Google Chrome's log list.
	LogListSignatureURL = "https://www.gstatic.com/ct/log_list/v3/log_list.sig"
	// AllLogListURL has the URL for the list of all known logs.
	AllLogListURL = "https://www.gstatic.com/ct/log_list/v3/all_logs_list.json"
	// AllLogListSignatureURL has the URL for the signature over the list of all known logs.
	AllLogListSignatureURL = "https://www.gstatic.com/ct/log_list/v3/all_logs_list.sig"
)

// Manually mapped from https://www.gstatic.com/ct/log_list/v3/log_list_schema.json

// LogList holds a collection of CT logs, grouped by operator.
type LogList struct {
	// IsAllLogs is set to true if the list contains all known logs, not
	// only usable ones.
	IsAllLogs bool `json:"is_all_logs,omitempty"`
	// Version is the version of the log list.
	Version string `json:"version,omitempty"`
	// LogListTimestamp is the time at which the log list was published.
	LogListTimestamp time.Time `json:"log_list_timestamp,omitempty"`
	// Operators is a list of CT log operators and the logs they operate.
	Operators []*Operator `json:"operators"`
}

// Operator holds a collection of CT logs run by the same organisation.
// It also provides information about that organisation, e.g. contact details.
type Operator struct {
	// Name is the name of the CT log operator.
	Name string `json:"name"`
	// Email lists the email addresses that can be used to contact this log
	// operator.
	Email []string `json:"email"`
	// Logs is a list of RFC 6962 CT logs run by this operator.
	Logs []*Log `json:"logs"`
	// TiledLogs is a list of Static CT API CT logs run by this operator.
	TiledLogs []*TiledLog `json:"tiled_logs"`
}

// Log describes a single RFC 6962 CT log. It is nearly the same as the TiledLog struct,
// but has a single URL field instead of SubmissionURL and MonitoringURL fields.
type Log struct {
	// Description is a human-readable string that describes the log.
	Description string `json:"description,omitempty"`
	// LogID is the SHA-256 hash of the log's public key.
	LogID []byte `json:"log_id"`
	// Key is the public key with which signatures can be verified.
	Key []byte `json:"key"`
	// URL is the address of the HTTPS API.
	URL string `json:"url"`
	// DNS is the address of the DNS API.
	DNS string `json:"dns,omitempty"`
	// MMD is the Maximum Merge Delay, in seconds. All submitted
	// certificates must be incorporated into the log within this time.
	MMD int32 `json:"mmd"`
	// PreviousOperators is a list of previous operators and the timestamp
	// of when they stopped running the log.
	PreviousOperators []*PreviousOperator `json:"previous_operators,omitempty"`
	// State is the current state of the log, from the perspective of the
	// log list distributor.
	State *LogStates `json:"state,omitempty"`
	// TemporalInterval, if set, indicates that this log only accepts
	// certificates with a NotAfter date in this time range.
	TemporalInterval *TemporalInterval `json:"temporal_interval,omitempty"`
	// Type indicates the purpose of this log, e.g. "test" or "prod".
	Type string `json:"log_type,omitempty"`
}

// TiledLog describes a Static CT API log. It is nearly the same as the Log struct,
// but has both SubmissionURL and MonitoringURL fields instead of a single URL field.
type TiledLog struct {
	// Description is a human-readable string that describes the log.
	Description string `json:"description,omitempty"`
	// LogID is the SHA-256 hash of the log's public key.
	LogID []byte `json:"log_id"`
	// Key is the public key with which signatures can be verified.
	Key []byte `json:"key"`
	// SubmissionURL
	SubmissionURL string `json:"submission_url"`
	// MonitoringURL
	MonitoringURL string `json:"monitoring_url"`
	// DNS is the address of the DNS API.
	DNS string `json:"dns,omitempty"`
	// MMD is the Maximum Merge Delay, in seconds. All submitted
	// certificates must be incorporated into the log within this time.
	MMD int32 `json:"mmd"`
	// PreviousOperators is a list of previous operators and the timestamp
	// of when they stopped running the log.
	PreviousOperators []*PreviousOperator `json:"previous_operators,omitempty"`
	// State is the current state of the log, from the perspective of the
	// log list distributor.
	State *LogStates `json:"state,omitempty"`
	// TemporalInterval, if set, indicates that this log only accepts
	// certificates with a NotAfter date in this time range.
	TemporalInterval *TemporalInterval `json:"temporal_interval,omitempty"`
	// Type indicates the purpose of this log, e.g. "test" or "prod".
	Type string `json:"log_type,omitempty"`
}

// PreviousOperator holds information about a log operator and the time at which
// they stopped running a log.
type PreviousOperator struct {
	// Name is the name of the CT log operator.
	Name string `json:"name"`
	// EndTime is the time at which the operator stopped running a log.
	EndTime time.Time `json:"end_time"`
}

// TemporalInterval is a time range.
type TemporalInterval struct {
	// StartInclusive is the beginning of the time range.
	StartInclusive time.Time `json:"start_inclusive"`
	// EndExclusive is just after the end of the time range.
	EndExclusive time.Time `json:"end_exclusive"`
}

// LogStatus indicates Log status.
type LogStatus int

// LogStatus values
const (
	UndefinedLogStatus LogStatus = iota
	PendingLogStatus
	QualifiedLogStatus
	UsableLogStatus
	ReadOnlyLogStatus
	RetiredLogStatus
	RejectedLogStatus
)

//go:generate stringer -type=LogStatus

// LogStates are the states that a CT log can be in, from the perspective of a
// user agent. Only one should be set - this is the current state.
type LogStates struct {
	// Pending indicates that the log is in the "pending" state.
	Pending *LogState `json:"pending,omitempty"`
	// Qualified indicates that the log is in the "qualified" state.
	Qualified *LogState `json:"qualified,omitempty"`
	// Usable indicates that the log is in the "usable" state.
	Usable *LogState `json:"usable,omitempty"`
	// ReadOnly indicates that the log is in the "readonly" state.
	ReadOnly *ReadOnlyLogState `json:"readonly,omitempty"`
	// Retired indicates that the log is in the "retired" state.
	Retired *LogState `json:"retired,omitempty"`
	// Rejected indicates that the log is in the "rejected" state.
	Rejected *LogState `json:"rejected,omitempty"`
}

// LogState contains details on the current state of a CT log.
type LogState struct {
	// Timestamp is the time when the state began.
	Timestamp time.Time `json:"timestamp"`
}

// ReadOnlyLogState contains details on the current state of a read-only CT log.
type ReadOnlyLogState struct {
	LogState
	// FinalTreeHead is the root hash and tree size at which the CT log was
	// made read-only. This should never change while the log is read-only.
	FinalTreeHead TreeHead `json:"final_tree_head"`
}

// TreeHead is the root hash and tree size of a CT log.
type TreeHead struct {
	// SHA256RootHash is the root hash of the CT log's Merkle tree.
	SHA256RootHash []byte `json:"sha256_root_hash"`
	// TreeSize is the size of the CT log's Merkle tree.
	TreeSize int64 `json:"tree_size"`
}

// LogStatus method returns Log-status enum value for descriptive struct.
func (ls *LogStates) LogStatus() LogStatus { _ = "STUB: not implemented"; return *new(LogStatus) }

// String method returns printable name of the state.
func (ls *LogStates) String() string { _ = "STUB: not implemented"; return "" }

// Active picks the set-up state. If multiple states are set (not expected) picks one of them.
func (ls *LogStates) Active() (*LogState, *ReadOnlyLogState) {
	_ = "STUB: not implemented"
	return nil, nil
}

// GoogleOperated returns whether Operator is considered to be Google.
func (op *Operator) GoogleOperated() bool { _ = "STUB: not implemented"; return false }

// NewFromJSON creates a LogList from JSON encoded data.
func NewFromJSON(llData []byte) (*LogList, error) { _ = "STUB: not implemented"; return nil, nil }

// NewFromSignedJSON creates a LogList from JSON encoded data, checking a
// signature along the way. The signature data should be provided as the
// raw signature data.
func NewFromSignedJSON(llData, rawSig []byte, pubKey crypto.PublicKey) (*LogList, error) {
	_ = "STUB: not implemented"
	return nil, nil
}

// FindLogByName returns all RFC 6962 logs whose names contain the given string.
func (ll *LogList) FindLogByName(name string) []*Log { _ = "STUB: not implemented"; return nil }

// FindLogByURL finds the RFC 6962 log with the given URL.
func (ll *LogList) FindLogByURL(url string) *Log { _ = "STUB: not implemented"; return nil }

// Don't count trailing slashes

// FindLogByKeyHash finds the RFC 6962 log with the given key hash.
func (ll *LogList) FindLogByKeyHash(keyhash [sha256.Size]byte) *Log {
	_ = "STUB: not implemented"
	return nil
}

// FindLogByKeyHashPrefix finds all RFC 6962 logs whose key hash starts with
// the prefix.
func (ll *LogList) FindLogByKeyHashPrefix(prefix string) []*Log {
	_ = "STUB: not implemented"
	return nil
}

// FindLogByKey finds the RFC 6962 log with the given DER-encoded key.
func (ll *LogList) FindLogByKey(key []byte) *Log { _ = "STUB: not implemented"; return nil }

var hexDigits = regexp.MustCompile("^[0-9a-fA-F]+$")

// FuzzyFindLog tries to find RFC 6962 logs that match the given unspecified
// input, whose format is unspecified.  This generally returns a single RFC 6962
// log, but if text input that matches multiple RFC 6962 log descriptions is
// provided, then multiple RFC 6962 logs may be returned.
func (ll *LogList) FuzzyFindLog(input string) []*Log { _ = "STUB: not implemented"; return nil }

// Try assuming the input is binary data of some form.  First base64:

// Now hex, but strip all internal whitespace first.

// Finally, allow hex strings with an odd number of digits.

// FindTiledLogByName returns all tiled logs whose names contain the given
// string.
func (ll *LogList) FindTiledLogByName(name string) []*TiledLog {
	_ = "STUB: not implemented"
	return nil
}

// FindTiledLogByURL finds the tiled log with the given URL.
func (ll *LogList) FindTiledLogByURL(url string) *TiledLog { _ = "STUB: not implemented"; return nil }

// Don't count trailing slashes

// FindTiledLogByKeyHash finds the tiled log with the given key hash.
func (ll *LogList) FindTiledLogByKeyHash(keyhash [sha256.Size]byte) *TiledLog {
	_ = "STUB: not implemented"
	return nil
}

// FindTiledLogByKeyHashPrefix finds all tiled logs whose key hash starts with
// the prefix.
func (ll *LogList) FindTiledLogByKeyHashPrefix(prefix string) []*TiledLog {
	_ = "STUB: not implemented"
	return nil
}

// FindTiledLogByKey finds the tiled log with the given DER-encoded key.
func (ll *LogList) FindTiledLogByKey(key []byte) *TiledLog { _ = "STUB: not implemented"; return nil }

// FuzzyFindTiledLog tries to find tiled logs that match the given unspecified
// input, whose format is unspecified.  This generally returns a single tiled
// log, but if text input that matches multiple tiled log descriptions is
// provided, then multiple tiled logs may be returned.
func (ll *LogList) FuzzyFindTiledLog(input string) []*TiledLog {
	_ = "STUB: not implemented"
	return nil
}

// Try assuming the input is binary data of some form.  First base64:

// Now hex, but strip all internal whitespace first.

// Finally, allow hex strings with an odd number of digits.

func stripInternalSpace(input string) string { _ = "STUB: not implemented"; return "" }
