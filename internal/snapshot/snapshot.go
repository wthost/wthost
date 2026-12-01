package snapshot

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// SchemaVersion is the version of the snapshot format written by this
// build, in "major.minor" form.
//
// The major version changes only when the format changes in a way that
// older readers cannot handle; snapshots with a different major version are
// rejected. The minor version changes when fields are added. Readers accept
// any minor version of their own major, ignoring fields they do not know,
// so an older wthost can still read a newer snapshot of the same major.
const SchemaVersion = "1.0"

// ErrUnsupportedSchema is returned by Read when the snapshot was written
// with an incompatible schema version, or is not a wthost snapshot at all.
var ErrUnsupportedSchema = errors.New("unsupported snapshot schema")

// Status describes the outcome of collecting one section.
type Status string

const (
	// StatusOK means the section was collected and Data holds the result.
	StatusOK Status = "ok"
	// StatusSkipped means the section could not be collected for an
	// expected reason, typically missing privileges; Reason explains why.
	StatusSkipped Status = "skipped"
	// StatusError means collecting the section failed unexpectedly; Reason
	// holds the error.
	StatusError Status = "error"
)

// Snapshot is everything wthost collected about a host at one point in time.
type Snapshot struct {
	// Schema is the SchemaVersion the snapshot was written with.
	Schema string `json:"schema"`
	// WthostVersion is the version of the wthost binary that collected it.
	WthostVersion string `json:"wthost_version"`
	// Host is the hostname at collection time.
	Host string `json:"host"`
	// CollectedAt is when collection started, in UTC.
	CollectedAt time.Time `json:"collected_at"`
	// Sections holds one entry per collector, keyed by collector name.
	Sections map[string]Section `json:"sections"`
}

// Section is the result of a single collector.
//
// Data is kept as raw JSON so that this package does not need to know the
// type of every collector. Each collector package defines its own data type,
// and consumers decode Data into that type.
type Section struct {
	Status Status `json:"status"`
	Reason string `json:"reason,omitempty"`
	// Warnings tells which details may be missing from Data, and why.
	Warnings []string        `json:"warnings,omitempty"`
	Data     json.RawMessage `json:"data,omitempty"`
}

// Write encodes s as indented JSON followed by a newline.
func Write(w io.Writer, s *Snapshot) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	// Config values such as sudoers rules and sshd options often contain
	// "<", ">" and "&". Replacing them with Unicode escape sequences is
	// valid JSON but makes the file much harder to read, and snapshots are
	// never embedded in HTML.
	enc.SetEscapeHTML(false)
	return enc.Encode(s)
}

// Read decodes a snapshot and checks that its schema version is one this
// build can read.
func Read(r io.Reader) (*Snapshot, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("read snapshot: %w", err)
	}

	// The schema is checked before decoding the rest, whose fields may have
	// different types in another major version. A type error here means that
	// there is no usable schema version, which checkSchema then reports.
	var header struct {
		Schema string `json:"schema"`
	}
	var typeErr *json.UnmarshalTypeError
	if err := json.Unmarshal(data, &header); err != nil && !errors.As(err, &typeErr) {
		return nil, fmt.Errorf("decode snapshot: %w", err)
	}
	if err := checkSchema(header.Schema); err != nil {
		return nil, err
	}

	var s Snapshot
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("decode snapshot: %w", err)
	}
	return &s, nil
}

// checkSchema accepts any "major.minor" version whose major matches
// SchemaVersion.
func checkSchema(version string) error {
	wantMajor, _, _ := strings.Cut(SchemaVersion, ".")

	major, minor, ok := strings.Cut(version, ".")
	if !ok || !isNumber(major) || !isNumber(minor) {
		return fmt.Errorf("%w: version %q is not in major.minor form (is this a wthost snapshot?)",
			ErrUnsupportedSchema, version)
	}
	if major != wantMajor {
		return fmt.Errorf("%w: version %s, this wthost reads %s.x",
			ErrUnsupportedSchema, version, wantMajor)
	}
	return nil
}

func isNumber(s string) bool {
	return s != "" && strings.Trim(s, "0123456789") == ""
}
