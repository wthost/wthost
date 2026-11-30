// Package cli implements the wthost command-line interface: subcommand
// dispatch, help output and version reporting.
package cli

import (
	"fmt"
	"io"
	"runtime/debug"
)

// Exit codes. Exit code 1 is deliberately left unused here so that commands
// can use it for a meaningful non-error result (for example "differences
// found"), keeping it distinct from an error. Usage errors and runtime errors
// share code 2, as in grep and diff.
const (
	exitOK    = 0
	exitUsage = 2
	exitError = 2
)

// version is injected at build time for release binaries:
//
//	go build -ldflags "-X github.com/wthost/wthost/internal/cli.version=v0.1.0"
var version = ""

// command is a single wthost subcommand.
type command struct {
	name    string
	summary string
	run     func(args []string, stdout, stderr io.Writer) int
}

// commands returns all subcommands in the order they appear in the help
// output. It is a function rather than a package-level variable because the
// help command refers back to this list, which would otherwise form an
// initialization cycle.
func commands() []command {
	return []command{
		{name: "collect", summary: "Collect a snapshot of this host as JSON", run: runCollect},
		{name: "help", summary: "Show this help", run: runHelp},
		{name: "version", summary: "Print the wthost version", run: runVersion},
	}
}

// Run executes wthost with the given arguments (without the program name)
// and returns the process exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return exitUsage
	}

	name := args[0]
	if name == "-h" || name == "--help" {
		name = "help"
	}

	for _, c := range commands() {
		if c.name == name {
			return c.run(args[1:], stdout, stderr)
		}
	}

	_, _ = fmt.Fprintf(stderr, "wthost: unknown command %q\n\n", args[0])
	printUsage(stderr)
	return exitUsage
}

func runHelp(_ []string, stdout, _ io.Writer) int {
	printUsage(stdout)
	return exitOK
}

func runVersion(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		_, _ = fmt.Fprintln(stderr, "wthost: version takes no arguments")
		return exitUsage
	}
	_, _ = fmt.Fprintf(stdout, "wthost %s\n", resolveVersion())
	return exitOK
}

// resolveVersion prefers the version injected at build time. Without it, it
// falls back to the module version recorded by the Go toolchain: the release
// when installed with "go install ...@vX.Y.Z", or a version derived from the
// commit when built in a git checkout. Builds without either report "dev".
func resolveVersion() string {
	if version != "" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		if v := info.Main.Version; v != "" && v != "(devel)" {
			return v
		}
	}
	return "dev"
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprint(w, "wthost documents what is on a Linux host.\n\n")
	_, _ = fmt.Fprint(w, "Usage:\n  wthost <command> [arguments]\n\n")
	_, _ = fmt.Fprint(w, "Commands:\n")
	for _, c := range commands() {
		_, _ = fmt.Fprintf(w, "  %-10s %s\n", c.name, c.summary)
	}
}
