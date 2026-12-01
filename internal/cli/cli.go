// Package cli implements the wthost command-line interface: subcommand
// dispatch, help output and version reporting.
package cli

import (
	"errors"
	"flag"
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
	name string
	// arguments is what follows the name in the usage line, if anything.
	arguments string
	summary   string
	// details is shown only in the help of the command itself.
	details string
	// setup defines the flags of the command and returns the function that
	// runs it with the arguments left after the flags.
	setup func(flags *flag.FlagSet) runFunc
}

type runFunc func(args []string, stdout, stderr io.Writer) int

// commands returns all subcommands in the order they appear in the help
// output. It is a function rather than a package-level variable because the
// help command refers back to this list, which would otherwise form an
// initialization cycle.
func commands() []command {
	return []command{
		{
			name:      "collect",
			arguments: "[-o FILE]",
			summary:   "Collect a snapshot of this host as JSON",
			details: "Without -o, the snapshot goes to standard output, which must be redirected\n" +
				"or piped. Sections that cannot be collected, for example because they need\n" +
				"more privileges, are reported on standard error and marked in the snapshot.\n" +
				"Warnings about facts that could not be read are counted there too. Neither\n" +
				"changes the exit code.",
			setup: setupCollect,
		},
		{
			name:      "help",
			arguments: "[command]",
			summary:   "Show help for wthost or a command",
			setup:     func(*flag.FlagSet) runFunc { return runHelp },
		},
		{
			name:    "version",
			summary: "Print the wthost version",
			setup:   func(*flag.FlagSet) runFunc { return runVersion },
		},
	}
}

func findCommand(name string) (command, bool) {
	for _, c := range commands() {
		if c.name == name {
			return c, true
		}
	}
	return command{}, false
}

// Run executes wthost with the given arguments (without the program name)
// and returns the process exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return exitUsage
	}

	name := args[0]
	switch name {
	case "-h", "--help":
		name = "help"
	case "--version":
		name = "version"
	}

	c, ok := findCommand(name)
	if !ok {
		return unknownCommand(name, stderr)
	}
	return c.run(args[1:], stdout, stderr)
}

// run parses the flags of the command and runs it.
func (c command) run(args []string, stdout, stderr io.Writer) int {
	flags, run := c.newFlagSet()
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			c.printHelp(stdout)
			return exitOK
		}
		_, _ = fmt.Fprintf(stderr, "wthost: %s: %v\n", c.name, err)
		return exitUsage
	}
	return run(flags.Args(), stdout, stderr)
}

func (c command) newFlagSet() (*flag.FlagSet, runFunc) {
	flags := flag.NewFlagSet(c.name, flag.ContinueOnError)
	// The flag package would print both errors and help to the same stream.
	// They are printed separately instead, so that help goes to stdout.
	flags.SetOutput(io.Discard)
	return flags, c.setup(flags)
}

func (c command) printHelp(w io.Writer) {
	usage := "wthost " + c.name
	if c.arguments != "" {
		usage += " " + c.arguments
	}
	_, _ = fmt.Fprintf(w, "%s.\n\nUsage:\n  %s\n\n", c.summary, usage)
	if c.details != "" {
		_, _ = fmt.Fprintf(w, "%s\n\n", c.details)
	}

	_, _ = fmt.Fprint(w, "Options:\n")
	flags, _ := c.newFlagSet()
	flags.VisitAll(func(f *flag.Flag) {
		value, description := flag.UnquoteUsage(f)
		option := "-" + f.Name
		if value != "" {
			option += " " + value
		}
		printOption(w, option, description)
	})
	printOption(w, "-h, --help", "Show this help")
}

func printOption(w io.Writer, option, description string) {
	_, _ = fmt.Fprintf(w, "  %-13s %s\n", option, description)
}

func unknownCommand(name string, stderr io.Writer) int {
	_, _ = fmt.Fprintf(stderr, "wthost: unknown command %q\n\n", name)
	printUsage(stderr)
	return exitUsage
}

func runHelp(args []string, stdout, stderr io.Writer) int {
	switch len(args) {
	case 0:
		printUsage(stdout)
		return exitOK
	case 1:
		c, ok := findCommand(args[0])
		if !ok {
			return unknownCommand(args[0], stderr)
		}
		c.printHelp(stdout)
		return exitOK
	default:
		_, _ = fmt.Fprintln(stderr, "wthost: help takes at most one command")
		return exitUsage
	}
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
	_, _ = fmt.Fprint(w, "\nOptions:\n")
	printOption(w, "-h, --help", "Show this help")
	printOption(w, "--version", "Print the wthost version")
	_, _ = fmt.Fprint(w, "\nExit codes:\n")
	_, _ = fmt.Fprintf(w, "  %d    Success\n", exitOK)
	_, _ = fmt.Fprintf(w, "  %d    Usage or runtime error\n", exitError)
	_, _ = fmt.Fprint(w, "\nRun \"wthost help <command>\" for details about a command.\n")
}
