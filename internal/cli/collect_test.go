package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wthost/wthost/internal/collect"
	"github.com/wthost/wthost/internal/snapshot"
)

func TestCollectArguments(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{"help", []string{"collect", "-h"}, exitOK, "-o FILE", ""},
		{"unknown flag", []string{"collect", "-x"}, exitUsage, "", "-x"},
		{"missing file name", []string{"collect", "-o"}, exitUsage, "", "needs an argument"},
		{"empty file name", []string{"collect", "-o", ""}, exitUsage, "", "file name is empty"},
		{"extra argument", []string{"collect", "extra"}, exitUsage, "", `unexpected argument "extra"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := Run(tt.args, &stdout, &stderr); code != tt.wantCode {
				t.Errorf("exit code = %d, want %d", code, tt.wantCode)
			}
			checkStream(t, "stdout", stdout.String(), tt.wantStdout)
			checkStream(t, "stderr", stderr.String(), tt.wantStderr)
		})
	}
}

func TestCollectToStdout(t *testing.T) {
	var stdout, stderr bytes.Buffer
	collectors := []collect.Collector{fakeCollector{name: "system"}}
	if code := runCollect(collectors, "", nil, &stdout, &stderr); code != exitOK {
		t.Fatalf("exit code = %d, want %d; stderr: %s", code, exitOK, stderr.String())
	}
	checkStream(t, "stderr", stderr.String(), "")
	if _, err := snapshot.Read(&stdout); err != nil {
		t.Errorf("stdout is not a valid snapshot: %v", err)
	}
}

func TestCollectedSections(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := Run([]string{"collect"}, &stdout, &stderr); code != exitOK {
		t.Fatalf("exit code = %d, want %d; stderr: %s", code, exitOK, stderr.String())
	}
	s, err := snapshot.Read(&stdout)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"system", "users"} {
		if status := s.Sections[name].Status; status != snapshot.StatusOK {
			t.Errorf("status of section %q = %q, want %q", name, status, snapshot.StatusOK)
		}
	}
	// Without root, /etc/sudoers cannot be read and the section is skipped.
	if _, ok := s.Sections["sudo"]; !ok {
		t.Error(`no section "sudo"`)
	}
}

// fakeCollector collects a section with the given name, or fails with err.
type fakeCollector struct {
	name     string
	warnings []string
	err      error
}

func (c fakeCollector) Name() string { return c.name }

func (c fakeCollector) Collect(context.Context) (collect.Result, error) {
	return collect.Result{Data: struct{}{}, Warnings: c.warnings}, c.err
}

func TestIncompleteSections(t *testing.T) {
	collectors := []collect.Collector{
		fakeCollector{name: "users", err: collect.Skip("run as root")},
		fakeCollector{name: "system"},
		fakeCollector{name: "ssh", err: errors.New("bad config")},
	}
	var stdout, stderr bytes.Buffer
	if code := runCollect(collectors, "", nil, &stdout, &stderr); code != exitOK {
		t.Errorf("exit code = %d, want %d", code, exitOK)
	}
	if _, err := snapshot.Read(&stdout); err != nil {
		t.Errorf("stdout is not a valid snapshot: %v", err)
	}
	want := "wthost: collect: ssh: error: bad config\nwthost: collect: users: skipped: run as root\n"
	if got := stderr.String(); got != want {
		t.Errorf("stderr = %q, want %q", got, want)
	}
}

// writerFunc is an io.Writer made from a function.
type writerFunc func(p []byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// TestReportsComeAfterWriting checks that the snapshot is written before
// anything is printed. Printing to a closed pipe kills the process.
func TestReportsComeAfterWriting(t *testing.T) {
	collectors := []collect.Collector{
		fakeCollector{name: "ssh", err: errors.New("bad config")},
		fakeCollector{name: "system", warnings: []string{"a"}},
	}
	path := filepath.Join(t.TempDir(), "snap.json")
	printed := 0
	stderr := writerFunc(func(p []byte) (int, error) {
		printed++
		if _, err := os.Stat(path); err != nil {
			t.Errorf("%q was printed before the snapshot was written", p)
		}
		return len(p), nil
	})
	if code := runCollect(collectors, path, nil, io.Discard, stderr); code != exitOK {
		t.Errorf("exit code = %d, want %d", code, exitOK)
	}
	if printed != 2 {
		t.Errorf("%d messages were printed, want 2", printed)
	}
}

func TestReasonsAreEscaped(t *testing.T) {
	tests := []struct {
		reason string
		want   string
	}{
		{`cannot read "/etc/ssh": größe`, `cannot read "/etc/ssh": größe`},
		{"first\nsecond", `"first\nsecond"`},
		{"\x1b[2Jcleared", `"\x1b[2Jcleared"`},
		{"invalid \xff byte", `"invalid \xff byte"`},
	}
	for _, tt := range tests {
		collectors := []collect.Collector{fakeCollector{name: "ssh", err: errors.New(tt.reason)}}
		var stderr bytes.Buffer
		if code := runCollect(collectors, "", nil, io.Discard, &stderr); code != exitOK {
			t.Errorf("exit code = %d, want %d", code, exitOK)
		}
		if got, want := stderr.String(), "wthost: collect: ssh: error: "+tt.want+"\n"; got != want {
			t.Errorf("stderr = %q, want %q", got, want)
		}
	}
}

// TestIncompleteSectionsOnFailure checks that incomplete sections are reported
// even if the snapshot cannot be written.
func TestIncompleteSectionsOnFailure(t *testing.T) {
	collectors := []collect.Collector{fakeCollector{name: "ssh", err: errors.New("bad config")}}
	var stderr bytes.Buffer
	if code := runCollect(collectors, t.TempDir(), nil, io.Discard, &stderr); code != exitError {
		t.Errorf("exit code = %d, want %d", code, exitError)
	}
	checkStream(t, "stderr", stderr.String(), "ssh: error: bad config")
}

func TestWarningSummary(t *testing.T) {
	tests := []struct {
		name       string
		collectors []collect.Collector
		want       string
	}{
		{"none", []collect.Collector{fakeCollector{name: "system"}}, ""},
		{
			"one",
			[]collect.Collector{fakeCollector{name: "system", warnings: []string{"a"}}},
			"wthost: collect: snapshot written with 1 warning, see \"warnings\" in: system\n",
		},
		{
			"several sections",
			[]collect.Collector{
				fakeCollector{name: "users", warnings: []string{"a", "b"}},
				fakeCollector{name: "ports"},
				fakeCollector{name: "ssh", warnings: []string{"c"}},
			},
			"wthost: collect: snapshot written with 3 warnings, see \"warnings\" in: ssh, users\n",
		},
		{
			"after incomplete sections",
			[]collect.Collector{
				fakeCollector{name: "system", warnings: []string{"a"}},
				fakeCollector{name: "users", err: collect.Skip("run as root")},
			},
			"wthost: collect: users: skipped: run as root\n" +
				"wthost: collect: snapshot written with 1 warning, see \"warnings\" in: system\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "snap.json")
			for _, output := range []string{"", path} {
				var stdout, stderr bytes.Buffer
				if code := runCollect(tt.collectors, output, nil, &stdout, &stderr); code != exitOK {
					t.Errorf("exit code = %d, want %d", code, exitOK)
				}
				if got := stderr.String(); got != tt.want {
					t.Errorf("stderr = %q, want %q", got, tt.want)
				}
			}
		})
	}
}

// TestNoWarningSummaryOnFailure checks that no snapshot is said to be written
// when it was not.
func TestNoWarningSummaryOnFailure(t *testing.T) {
	collectors := []collect.Collector{
		fakeCollector{name: "system", warnings: []string{"a"}},
	}
	var stdout, stderr bytes.Buffer
	if code := runCollect(collectors, t.TempDir(), nil, &stdout, &stderr); code != exitError {
		t.Errorf("exit code = %d, want %d", code, exitError)
	}
	if got := stderr.String(); strings.Contains(got, "warning") {
		t.Errorf("stderr = %q, want no warning summary", got)
	}
}

func TestCollectToFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "snap.json")

	// The second run overwrites a world-readable file.
	for _, step := range []string{"new file", "overwrite"} {
		if step == "overwrite" {
			if err := os.WriteFile(path, []byte("old"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, 0o644); err != nil {
				t.Fatal(err)
			}
		}

		var stdout, stderr bytes.Buffer
		if code := Run([]string{"collect", "-o", path}, &stdout, &stderr); code != exitOK {
			t.Fatalf("%s: exit code = %d, want %d; stderr: %s", step, code, exitOK, stderr.String())
		}
		checkStream(t, "stdout", stdout.String(), "")

		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if mode := info.Mode().Perm(); mode != 0o600 {
			t.Errorf("%s: mode = %o, want 600", step, mode)
		}
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := snapshot.Read(f); err != nil {
			t.Errorf("%s: file is not a valid snapshot: %v", step, err)
		}
		_ = f.Close()
		checkOnlyEntry(t, dir, "snap.json")
	}
}

func TestCollectToFileErrors(t *testing.T) {
	t.Run("missing directory", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "missing", "snap.json")
		checkCollectFails(t, path, "cannot write "+path+": cannot create a temporary file in "+filepath.Dir(path)+": no such file or directory")
	})

	t.Run("directory", func(t *testing.T) {
		checkCollectFails(t, t.TempDir(), "not a regular file")
	})

	t.Run("read-only file", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "baseline.json")
		if err := os.WriteFile(path, []byte("old"), 0o444); err != nil {
			t.Fatal(err)
		}
		checkCollectFails(t, path, "file is read-only")
		if got, err := os.ReadFile(path); err != nil || string(got) != "old" {
			t.Errorf("file contains %q (error %v), want it unchanged", got, err)
		}
		checkOnlyEntry(t, dir, "baseline.json")
	})

	t.Run("directory without write permission", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root can write to any directory")
		}
		dir := t.TempDir()
		path := filepath.Join(dir, "snap.json")
		if err := os.WriteFile(path, []byte("old"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o555); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = os.Chmod(dir, 0o755) }()
		checkCollectFails(t, path, "cannot create a temporary file in "+dir+": permission denied")
	})

	t.Run("symlink", func(t *testing.T) {
		dir := t.TempDir()
		link := filepath.Join(dir, "link")
		if err := os.Symlink(os.DevNull, link); err != nil {
			t.Fatal(err)
		}
		checkCollectFails(t, link, "not a regular file")
		checkOnlyEntry(t, dir, "link")
	})
}

func TestInterruptedWriteKeepsExistingFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "snap.json")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := writeSnapshotFile(ctx, path, &snapshot.Snapshot{Schema: snapshot.SchemaVersion})
	if err == nil || !strings.Contains(err.Error(), "interrupted") {
		t.Errorf("error = %v, want it to contain %q", err, "interrupted")
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "old" {
		t.Errorf("file contains %q, want it unchanged", got)
	}
	checkOnlyEntry(t, dir, "snap.json")
}

func TestFailedWriteKeepsExistingFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "snap.json")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Data that is not valid JSON makes the write fail after the temporary
	// file has been created.
	s := &snapshot.Snapshot{
		Schema: snapshot.SchemaVersion,
		Sections: map[string]snapshot.Section{
			"ssh": {Status: snapshot.StatusOK, Data: json.RawMessage("{")},
		},
	}
	err := writeSnapshotFile(context.Background(), path, s)
	if err == nil || !strings.Contains(err.Error(), "cannot write "+path) {
		t.Errorf("error = %v, want it to contain %q", err, "cannot write "+path)
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "old" {
		t.Errorf("file contains %q, want it unchanged", got)
	}
	checkOnlyEntry(t, dir, "snap.json")
}

func TestIsTerminal(t *testing.T) {
	// A pseudo-terminal master is a character device that can be opened
	// without a controlling terminal, so this also works in CI.
	pty, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		t.Skipf("no pseudo-terminal available: %v", err)
	}
	defer func() { _ = pty.Close() }()
	null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = null.Close() }()
	regular, err := os.Create(filepath.Join(t.TempDir(), "file"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = regular.Close() }()

	if !isTerminal(pty) {
		t.Error("isTerminal(pseudo-terminal) = false, want true")
	}
	if isTerminal(null) {
		t.Error("isTerminal(/dev/null) = true, want false")
	}
	if isTerminal(regular) {
		t.Error("isTerminal(regular file) = true, want false")
	}
	if isTerminal(&bytes.Buffer{}) {
		t.Error("isTerminal(buffer) = true, want false")
	}

	var stderr bytes.Buffer
	if code := Run([]string{"collect"}, pty, &stderr); code != exitUsage {
		t.Errorf("collect to a terminal: exit code = %d, want %d", code, exitUsage)
	}
	checkStream(t, "stderr", stderr.String(), "use -o FILE")
}

// checkCollectFails checks that "collect -o path" fails with the given
// message.
func checkCollectFails(t *testing.T, path, wantStderr string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	if code := Run([]string{"collect", "-o", path}, &stdout, &stderr); code != exitError {
		t.Errorf("exit code = %d, want %d", code, exitError)
	}
	checkStream(t, "stdout", stdout.String(), "")
	checkStream(t, "stderr", stderr.String(), wantStderr)
}

// checkOnlyEntry checks that dir contains a single entry with the given name,
// meaning that no temporary files were left behind.
func checkOnlyEntry(t *testing.T, dir, name string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != name {
		t.Errorf("directory contains %v, want only %s", entries, name)
	}
}
