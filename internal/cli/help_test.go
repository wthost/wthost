package cli

import (
	"bytes"
	"flag"
	"strings"
	"testing"
)

// output runs wthost, which must succeed without writing to stderr, and
// returns what it wrote to stdout.
func output(t *testing.T, args ...string) string {
	t.Helper()
	var stdout, stderr bytes.Buffer
	if code := Run(args, &stdout, &stderr); code != exitOK {
		t.Errorf("%v: exit code = %d, want %d", args, code, exitOK)
	}
	checkStream(t, "stderr", stderr.String(), "")
	return stdout.String()
}

func TestUsage(t *testing.T) {
	got := output(t, "help")
	for _, args := range [][]string{{"-h"}, {"--help"}} {
		if other := output(t, args...); other != got {
			t.Errorf("%v differs from help:\n%s\nhelp:\n%s", args, other, got)
		}
	}

	for _, want := range []string{"Usage:", "-h, --help", "--version", "Exit codes:\n  0    Success\n  2    Usage or runtime error\n", `"wthost help <command>"`} {
		if !strings.Contains(got, want) {
			t.Errorf("help does not contain %q:\n%s", want, got)
		}
	}
	for _, c := range commands() {
		if !strings.Contains(got, "\n  "+c.name+" ") || !strings.Contains(got, c.summary) {
			t.Errorf("help does not list command %q with its summary:\n%s", c.name, got)
		}
	}
}

// TestEveryCommandHasHelp covers commands added later as well, since it goes
// through the list of commands.
func TestEveryCommandHasHelp(t *testing.T) {
	for _, c := range commands() {
		t.Run(c.name, func(t *testing.T) {
			got := output(t, "help", c.name)
			for _, flagName := range []string{"-h", "--help"} {
				if other := output(t, c.name, flagName); other != got {
					t.Errorf("%s %s differs from help %s:\n%s\nhelp:\n%s", c.name, flagName, c.name, other, got)
				}
			}

			if c.summary == "" {
				t.Error("command has no summary")
			}
			for _, want := range []string{c.summary, "Usage:\n  wthost " + c.name, c.arguments, c.details, "-h, --help"} {
				if !strings.Contains(got, want) {
					t.Errorf("help does not contain %q:\n%s", want, got)
				}
			}

			flags, _ := c.newFlagSet()
			flags.VisitAll(func(f *flag.Flag) {
				value, description := flag.UnquoteUsage(f)
				if description == "" {
					t.Errorf("flag -%s has no description", f.Name)
				}
				if !strings.Contains(got, strings.TrimSpace("-"+f.Name+" "+value)) || !strings.Contains(got, description) {
					t.Errorf("help does not describe flag -%s:\n%s", f.Name, got)
				}
				if !strings.Contains(c.arguments, "-"+f.Name) {
					t.Errorf("usage line %q does not mention flag -%s", c.arguments, f.Name)
				}
			})
		})
	}
}

func TestVersionFlag(t *testing.T) {
	if got, want := output(t, "--version"), output(t, "version"); got != want {
		t.Errorf("--version = %q, want the output of version, %q", got, want)
	}
}

func TestHelpErrors(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantStderr string
	}{
		{"unknown command", []string{"help", "frobnicate"}, `unknown command "frobnicate"`},
		{"too many commands", []string{"help", "collect", "version"}, "at most one command"},
		{"unknown flag", []string{"version", "-x"}, "wthost: version: flag provided but not defined: -x"},
		{"version flag with argument", []string{"--version", "extra"}, "takes no arguments"},
		{"short version flag is not defined", []string{"-v"}, `unknown command "-v"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := Run(tt.args, &stdout, &stderr); code != exitUsage {
				t.Errorf("exit code = %d, want %d", code, exitUsage)
			}
			checkStream(t, "stdout", stdout.String(), "")
			checkStream(t, "stderr", stderr.String(), tt.wantStderr)
		})
	}
}
