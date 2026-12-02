package collect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"time"

	"github.com/wthost/wthost/internal/snapshot"
)

// Collector gathers one section of a snapshot.
type Collector interface {
	// Name is the key of the section in the snapshot. It must be unique.
	Name() string
	// Collect gathers the section.
	//
	// An error made with Skip, or one that wraps fs.ErrPermission, marks the
	// section as skipped. Any other error marks it as failed.
	Collect(ctx context.Context) (Result, error)
}

// Result is what a collector gathered.
type Result struct {
	// Data must be encodable as JSON and must not be nil. A collector that
	// finds nothing returns an empty value.
	Data any
	// Warnings lists problems that did not prevent the rest of the section
	// from being collected. They are kept even if Collect also
	// returns an error.
	Warnings []string
}

// SkipError reports that a section could not be collected for an expected
// reason, such as a program that is not installed.
type SkipError struct {
	Reason string
}

func (e *SkipError) Error() string { return e.Reason }

// Skip returns a SkipError with the given reason.
func Skip(reason string) error {
	return &SkipError{Reason: reason}
}

// PathError prefixes err with the full path of name, a file name relative to
// the root directory as used by the fs package, in place of the path that
// the error may already have.
func PathError(name string, err error) error {
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		err = pathErr.Err
	}
	return fmt.Errorf("/%s: %w", name, err)
}

// Run runs the collectors one after another and returns the snapshot.
//
// A collector that fails only affects its own section. Run itself returns an
// error when the collectors are misconfigured (empty or duplicate names) or
// when the hostname cannot be determined.
func Run(ctx context.Context, wthostVersion string, collectors []Collector) (*snapshot.Snapshot, error) {
	seen := make(map[string]bool, len(collectors))
	for _, c := range collectors {
		name := c.Name()
		if name == "" {
			return nil, errors.New("collector with an empty name")
		}
		if seen[name] {
			return nil, fmt.Errorf("duplicate collector name %q", name)
		}
		seen[name] = true
	}

	host, err := os.Hostname()
	if err != nil {
		return nil, fmt.Errorf("get hostname: %w", err)
	}

	s := &snapshot.Snapshot{
		Schema:        snapshot.SchemaVersion,
		WthostVersion: wthostVersion,
		Host:          host,
		CollectedAt:   time.Now().UTC(),
		Sections:      make(map[string]snapshot.Section, len(collectors)),
	}
	for _, c := range collectors {
		s.Sections[c.Name()] = runOne(ctx, c)
	}
	return s, nil
}

// runOne runs a single collector and converts its outcome to a section.
func runOne(ctx context.Context, c Collector) (section snapshot.Section) {
	// A bug in one collector must not cost the user the other sections.
	defer func() {
		if r := recover(); r != nil {
			section = snapshot.Section{
				Status: snapshot.StatusError,
				Reason: fmt.Sprintf("panic: %v", r),
			}
		}
	}()

	result, err := c.Collect(ctx)
	var raw json.RawMessage
	if err == nil {
		raw, err = encodeData(result.Data)
	}
	if err != nil {
		section = failedSection(err, os.Geteuid())
	} else {
		section = snapshot.Section{Status: snapshot.StatusOK, Data: raw}
	}
	section.Warnings = result.Warnings
	return section
}

// encodeData encodes section data without escaping HTML characters, since
// snapshot.Write cannot undo the escaping later.
func encodeData(data any) (json.RawMessage, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(data); err != nil {
		return nil, fmt.Errorf("encode data: %w", err)
	}

	raw := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	// Consumers could not tell null from an empty result.
	if string(raw) == "null" {
		return nil, errors.New("collector returned no data")
	}
	return raw, nil
}

// failedSection maps a collector error to a skipped or failed section. euid
// is the effective user ID that the collector ran with.
func failedSection(err error, euid int) snapshot.Section {
	var skip *SkipError
	switch {
	case errors.As(err, &skip):
		return snapshot.Section{Status: snapshot.StatusSkipped, Reason: skip.Reason}
	case errors.Is(err, fs.ErrPermission):
		reason := err.Error()
		// Root can be denied too, for example in a container or by SELinux.
		if euid != 0 {
			reason += " (run as root to collect this section)"
		}
		return snapshot.Section{Status: snapshot.StatusSkipped, Reason: reason}
	default:
		return snapshot.Section{Status: snapshot.StatusError, Reason: err.Error()}
	}
}
