package snapshot

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// sample returns a snapshot with one section of each status.
func sample() *Snapshot {
	return &Snapshot{
		Schema:        SchemaVersion,
		WthostVersion: "v0.1.0",
		Host:          "web01",
		CollectedAt:   time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		Sections: map[string]Section{
			"system":   {Status: StatusOK, Data: json.RawMessage(`{"os":"Ubuntu","cpus":4}`)},
			"sudo":     {Status: StatusSkipped, Reason: "permission denied"},
			"firewall": {Status: StatusError, Reason: "unexpected output"},
		},
	}
}

func TestRoundTrip(t *testing.T) {
	var first bytes.Buffer
	if err := Write(&first, sample()); err != nil {
		t.Fatalf("Write: %v", err)
	}

	got, err := Read(bytes.NewReader(first.Bytes()))
	if err != nil {
		t.Fatalf("Read: %v", err)
	}

	want := sample()
	if got.Schema != want.Schema {
		t.Errorf("Schema = %q, want %q", got.Schema, want.Schema)
	}
	if got.WthostVersion != want.WthostVersion {
		t.Errorf("WthostVersion = %q, want %q", got.WthostVersion, want.WthostVersion)
	}
	if got.Host != want.Host {
		t.Errorf("Host = %q, want %q", got.Host, want.Host)
	}
	if !got.CollectedAt.Equal(want.CollectedAt) {
		t.Errorf("CollectedAt = %v, want %v", got.CollectedAt, want.CollectedAt)
	}
	if len(got.Sections) != len(want.Sections) {
		t.Errorf("got %d sections, want %d", len(got.Sections), len(want.Sections))
	}
	for name, w := range want.Sections {
		g := got.Sections[name]
		if g.Status != w.Status || g.Reason != w.Reason {
			t.Errorf("section %s = (%q, %q), want (%q, %q)", name, g.Status, g.Reason, w.Status, w.Reason)
		}
	}

	// Writing the decoded snapshot again must give the same bytes. This also
	// covers Data, whose whitespace differs from the original after indenting.
	var second bytes.Buffer
	if err := Write(&second, got); err != nil {
		t.Fatalf("second Write: %v", err)
	}
	if first.String() != second.String() {
		t.Errorf("output changed after a round trip:\n%s\nthen:\n%s", first.String(), second.String())
	}
}

func TestWriteDoesNotEscapeHTML(t *testing.T) {
	s := sample()
	s.Sections["sudo"] = Section{Status: StatusSkipped, Reason: "<a> & <b>"}
	s.Sections["ssh"] = Section{Status: StatusOK, Data: json.RawMessage(`{"banner":"<hi> & bye"}`)}

	var buf bytes.Buffer
	if err := Write(&buf, s); err != nil {
		t.Fatalf("Write: %v", err)
	}
	for _, want := range []string{"<a> & <b>", "<hi> & bye"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("output does not contain %q:\n%s", want, buf.String())
		}
	}
}

func TestReadSchemaVersion(t *testing.T) {
	tests := []struct {
		version string
		ok      bool
	}{
		{"1.0", true},
		{"1.7", true},
		{"2.0", false},
		{"0.9", false},
		{"1", false},
		{"1.x", false},
		{"1.", false},
		{"1.+5", false},
		{"1.-0", false},
		{"1.99999999999999999999", true},
		{"", false},
	}
	for _, tt := range tests {
		t.Run(tt.version, func(t *testing.T) {
			_, err := Read(strings.NewReader(`{"schema":"` + tt.version + `","unknown_field":true}`))
			if tt.ok && err != nil {
				t.Errorf("Read: %v, want no error", err)
			}
			if !tt.ok && !errors.Is(err, ErrUnsupportedSchema) {
				t.Errorf("Read error = %v, want ErrUnsupportedSchema", err)
			}
		})
	}
}

func TestReadIncompatibleDocument(t *testing.T) {
	// Field types may differ in another major version, and other JSON files
	// may have any shape. Both must be reported as unsupported rather than
	// as a JSON type error.
	for _, in := range []string{
		`{"schema":"2.0","sections":[]}`,
		`{"schema":1}`,
		`{}`,
		`[]`,
	} {
		t.Run(in, func(t *testing.T) {
			if _, err := Read(strings.NewReader(in)); !errors.Is(err, ErrUnsupportedSchema) {
				t.Errorf("Read error = %v, want ErrUnsupportedSchema", err)
			}
		})
	}
}

func TestReadInvalidJSON(t *testing.T) {
	for _, in := range []string{"", "not json", `{"schema":"1.0"`, `{"schema":"1.0"} {"schema":"1.0"}`} {
		t.Run(in, func(t *testing.T) {
			_, err := Read(strings.NewReader(in))
			if err == nil {
				t.Fatal("Read succeeded, want an error")
			}
			if errors.Is(err, ErrUnsupportedSchema) {
				t.Errorf("Read error = %v, want a decode error", err)
			}
		})
	}
}
