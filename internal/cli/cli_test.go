package cli

import (
	"bytes"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string // substring expected in stdout; empty means stdout must be empty
		wantStderr string // substring expected in stderr; empty means stderr must be empty
	}{
		{
			name:       "no arguments prints usage to stderr",
			args:       nil,
			wantCode:   exitUsage,
			wantStderr: "Usage:",
		},
		{
			name:       "help prints usage to stdout",
			args:       []string{"help"},
			wantCode:   exitOK,
			wantStdout: "Usage:",
		},
		{
			name:       "short help flag",
			args:       []string{"-h"},
			wantCode:   exitOK,
			wantStdout: "Usage:",
		},
		{
			name:       "long help flag",
			args:       []string{"--help"},
			wantCode:   exitOK,
			wantStdout: "Usage:",
		},
		{
			name:       "version",
			args:       []string{"version"},
			wantCode:   exitOK,
			wantStdout: "wthost ",
		},
		{
			name:       "version rejects arguments",
			args:       []string{"version", "extra"},
			wantCode:   exitUsage,
			wantStderr: "takes no arguments",
		},
		{
			name:       "unknown command",
			args:       []string{"frobnicate"},
			wantCode:   exitUsage,
			wantStderr: `unknown command "frobnicate"`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := Run(tt.args, &stdout, &stderr)

			if code != tt.wantCode {
				t.Errorf("exit code = %d, want %d", code, tt.wantCode)
			}
			checkStream(t, "stdout", stdout.String(), tt.wantStdout)
			checkStream(t, "stderr", stderr.String(), tt.wantStderr)
		})
	}
}

func TestHelpListsAllCommands(t *testing.T) {
	var stdout bytes.Buffer
	Run([]string{"help"}, &stdout, &bytes.Buffer{})

	for _, c := range commands() {
		if !strings.Contains(stdout.String(), c.name) {
			t.Errorf("help output does not mention command %q", c.name)
		}
	}
}

func TestResolveVersionPrefersInjectedValue(t *testing.T) {
	old := version
	t.Cleanup(func() { version = old })

	version = "v9.9.9"
	if got := resolveVersion(); got != "v9.9.9" {
		t.Errorf("resolveVersion() = %q, want %q", got, "v9.9.9")
	}
}

func checkStream(t *testing.T, name, got, want string) {
	t.Helper()
	if want == "" {
		if got != "" {
			t.Errorf("%s = %q, want empty", name, got)
		}
		return
	}
	if !strings.Contains(got, want) {
		t.Errorf("%s = %q, want it to contain %q", name, got, want)
	}
}
