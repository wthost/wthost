package collect

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/wthost/wthost/internal/snapshot"
)

// fake is a Collector whose result is given by a function.
type fake struct {
	name    string
	collect func() (any, error)
}

func (f fake) Name() string { return f.name }

func (f fake) Collect(context.Context) (Result, error) {
	data, err := f.collect()
	return Result{Data: data}, err
}

// fakeWithWarnings is a Collector that returns its fields.
type fakeWithWarnings struct {
	name     string
	warnings []string
	err      error
}

func (f fakeWithWarnings) Name() string { return f.name }

func (f fakeWithWarnings) Collect(context.Context) (Result, error) {
	return Result{Data: true, Warnings: f.warnings}, f.err
}

func TestRunMapsOutcomesToSections(t *testing.T) {
	permission := &fs.PathError{Op: "open", Path: "/etc/shadow", Err: fs.ErrPermission}

	tests := []struct {
		name       string
		collect    func() (any, error)
		wantStatus snapshot.Status
		wantReason string // substring; empty means there must be no reason
		wantData   string
	}{
		{
			name:       "success",
			collect:    func() (any, error) { return map[string]int{"cpus": 4}, nil },
			wantStatus: snapshot.StatusOK,
			wantData:   `{"cpus":4}`,
		},
		{
			name:       "explicit skip",
			collect:    func() (any, error) { return nil, Skip("ufw is not installed") },
			wantStatus: snapshot.StatusSkipped,
			wantReason: "ufw is not installed",
		},
		{
			name:       "wrapped skip",
			collect:    func() (any, error) { return nil, fmt.Errorf("detect: %w", Skip("not installed")) },
			wantStatus: snapshot.StatusSkipped,
			wantReason: "not installed",
		},
		{
			name:       "permission error",
			collect:    func() (any, error) { return nil, fmt.Errorf("read: %w", permission) },
			wantStatus: snapshot.StatusSkipped,
			wantReason: "permission denied",
		},
		{
			name:       "other error",
			collect:    func() (any, error) { return nil, errors.New("boom") },
			wantStatus: snapshot.StatusError,
			wantReason: "boom",
		},
		{
			name:       "panic",
			collect:    func() (any, error) { panic("out of range") },
			wantStatus: snapshot.StatusError,
			wantReason: "panic: out of range",
		},
		{
			name:       "no data",
			collect:    func() (any, error) { return nil, nil },
			wantStatus: snapshot.StatusError,
			wantReason: "no data",
		},
		{
			name:       "nil slice",
			collect:    func() (any, error) { return []string(nil), nil },
			wantStatus: snapshot.StatusError,
			wantReason: "no data",
		},
		{
			name:       "data that cannot be encoded",
			collect:    func() (any, error) { return make(chan int), nil },
			wantStatus: snapshot.StatusError,
			wantReason: "encode data",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// The second collector checks that the first one does not stop
			// the run.
			s, err := Run(context.Background(), "test", []Collector{
				fake{"subject", tt.collect},
				fake{"after", func() (any, error) { return true, nil }},
			})
			if err != nil {
				t.Fatalf("Run: %v", err)
			}

			got := s.Sections["subject"]
			if got.Status != tt.wantStatus {
				t.Errorf("status = %q, want %q", got.Status, tt.wantStatus)
			}
			if tt.wantReason == "" && got.Reason != "" {
				t.Errorf("reason = %q, want none", got.Reason)
			}
			if !strings.Contains(got.Reason, tt.wantReason) {
				t.Errorf("reason = %q, want it to contain %q", got.Reason, tt.wantReason)
			}
			if string(got.Data) != tt.wantData {
				t.Errorf("data = %s, want %s", got.Data, tt.wantData)
			}
			if after := s.Sections["after"]; after.Status != snapshot.StatusOK {
				t.Errorf("next collector status = %q, want %q", after.Status, snapshot.StatusOK)
			}
		})
	}
}

func TestRunKeepsWarnings(t *testing.T) {
	want := []string{"a", "b"}
	s, err := Run(context.Background(), "test", []Collector{
		fakeWithWarnings{"ok", want, nil},
		fakeWithWarnings{"failed", want, errors.New("boom")},
		fakeWithWarnings{"none", nil, nil},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	for _, name := range []string{"ok", "failed"} {
		if got := s.Sections[name].Warnings; !slices.Equal(got, want) {
			t.Errorf("warnings of %q = %q, want %q", name, got, want)
		}
	}

	var buf bytes.Buffer
	if err := snapshot.Write(&buf, s); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if got := strings.Count(buf.String(), `"warnings"`); got != 2 {
		t.Errorf("snapshot has %d lists of warnings, want 2:\n%s", got, buf.String())
	}
}

func TestPermissionHintIsOnlyForNonRoot(t *testing.T) {
	const hint = "run as root"
	if got := failedSection(fs.ErrPermission, 1000); !strings.Contains(got.Reason, hint) {
		t.Errorf("reason for a normal user = %q, want it to contain %q", got.Reason, hint)
	}
	got := failedSection(fs.ErrPermission, 0)
	if strings.Contains(got.Reason, hint) {
		t.Errorf("reason for root = %q, want no %q", got.Reason, hint)
	}
	if got.Status != snapshot.StatusSkipped {
		t.Errorf("status for root = %q, want %q", got.Status, snapshot.StatusSkipped)
	}
}

func TestRunDoesNotEscapeHTML(t *testing.T) {
	const text = "<a> & <b>"
	s, err := Run(context.Background(), "test", []Collector{
		fake{"ssh", func() (any, error) { return map[string]string{"banner": text}, nil }},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}

	var buf bytes.Buffer
	if err := snapshot.Write(&buf, s); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if !strings.Contains(buf.String(), text) {
		t.Errorf("output does not contain %q:\n%s", text, buf.String())
	}
}

func TestRunFillsHeader(t *testing.T) {
	before := time.Now()
	s, err := Run(context.Background(), "v1.2.3", nil)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}

	host, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	if s.Schema != snapshot.SchemaVersion {
		t.Errorf("Schema = %q, want %q", s.Schema, snapshot.SchemaVersion)
	}
	if s.WthostVersion != "v1.2.3" {
		t.Errorf("WthostVersion = %q, want v1.2.3", s.WthostVersion)
	}
	if s.Host != host {
		t.Errorf("Host = %q, want %q", s.Host, host)
	}
	if s.CollectedAt.Location() != time.UTC {
		t.Errorf("CollectedAt is in %v, want UTC", s.CollectedAt.Location())
	}
	if s.CollectedAt.Before(before) || s.CollectedAt.After(time.Now()) {
		t.Errorf("CollectedAt = %v, want the current time", s.CollectedAt)
	}
	// A nil map would be written as null instead of {}.
	if s.Sections == nil {
		t.Error("Sections is nil, want an empty map")
	}
}

func TestRunRejectsBadNames(t *testing.T) {
	never := func() (any, error) {
		t.Error("collector ran despite the bad names")
		return nil, nil
	}
	tests := map[string][]Collector{
		"empty":     {fake{"", never}},
		"duplicate": {fake{"ssh", never}, fake{"ssh", never}},
	}
	for name, collectors := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := Run(context.Background(), "test", collectors); err == nil {
				t.Error("Run succeeded, want an error")
			}
		})
	}
}
