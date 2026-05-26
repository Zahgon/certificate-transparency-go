package x509

// Error implements the error interface and describes a single error in an X.509 certificate or CRL.
type Error struct {
	ID       ErrorID
	Category ErrCategory
	Summary  string
	Field    string
	SpecRef  string
	SpecText string
	// Fatal indicates that parsing has been aborted.
	Fatal bool
}

func (err Error) Error() string { _ = "STUB: not implemented"; return "" }

// VerboseError creates a more verbose error string, including spec details.
func (err Error) VerboseError() string { _ = "STUB: not implemented"; return "" }

// ErrCategory indicates the category of an x509.Error.
type ErrCategory int

// ErrCategory values.
const (
	UnknownCategory ErrCategory = iota
	// Errors in ASN.1 encoding
	InvalidASN1Encoding
	InvalidASN1Content
	InvalidASN1DER
	// Errors in ASN.1 relative to schema
	InvalidValueRange
	InvalidASN1Type
	UnexpectedAdditionalData
	// Errors in X.509
	PoorlyFormedCertificate // Fails a SHOULD clause
	MalformedCertificate    // Fails a MUST clause
	PoorlyFormedCRL         // Fails a SHOULD clause
	MalformedCRL            // Fails a MUST clause
	// Errors relative to CA/Browser Forum guidelines
	BaselineRequirementsFailure
	EVRequirementsFailure
	// Other errors
	InsecureAlgorithm
	UnrecognizedValue
)

func (category ErrCategory) String() string { _ = "STUB: not implemented"; return "" }

// ErrorID is an identifier for an x509.Error, to allow filtering.
type ErrorID int

// Errors implements the error interface and holds a collection of errors found in a certificate or CRL.
type Errors struct {
	Errs []Error
}

// Error converts to a string.
func (e *Errors) Error() string { _ = "STUB: not implemented"; return "" }

// VerboseError creates a more verbose error string, including spec details.
func (e *Errors) VerboseError() string { _ = "STUB: not implemented"; return "" }

// Fatal indicates whether e includes a fatal error
func (e *Errors) Fatal() bool { _ = "STUB: not implemented"; return false }

// Empty indicates whether e has no errors.
func (e *Errors) Empty() bool { _ = "STUB: not implemented"; return false }

// FirstFatal returns the first fatal error in e, or nil
// if there is no fatal error.
func (e *Errors) FirstFatal() error { _ = "STUB: not implemented"; return nil }

// AddID adds the Error identified by the given id to an x509.Errors.
func (e *Errors) AddID(id ErrorID, args ...interface{}) { _ = "STUB: not implemented"; return }

func (e Errors) combineErrors(errfn func(Error) string) string {
	_ = "STUB: not implemented"
	return ""
}

// Filter creates a new Errors object with any entries from the filtered
// list of IDs removed.
func (e Errors) Filter(filtered []ErrorID) Errors { _ = "STUB: not implemented"; return *new(Errors) }

// ErrorFilter builds a list of error IDs (suitable for use with Errors.Filter) from a comma-separated string.
func ErrorFilter(ignore string) []ErrorID { _ = "STUB: not implemented"; return nil }
