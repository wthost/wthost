package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/wthost/wthost/internal/collect"
	"github.com/wthost/wthost/internal/collect/sudo"
	"github.com/wthost/wthost/internal/collect/system"
	"github.com/wthost/wthost/internal/collect/users"
	"github.com/wthost/wthost/internal/snapshot"
)

// defaultCollectors returns the collectors that make up a full snapshot.
func defaultCollectors() []collect.Collector {
	return []collect.Collector{
		system.New(os.DirFS("/")),
		users.New(os.DirFS("/")),
		sudo.New(os.DirFS("/")),
	}
}

func setupCollect(flags *flag.FlagSet) runFunc {
	var output string
	flags.Func("o", "Write the snapshot to `FILE`, readable only by its owner", func(v string) error {
		// An empty name usually comes from an unset shell variable. Falling
		// back to stdout would hide that mistake.
		if v == "" {
			return errors.New("file name is empty")
		}
		output = v
		return nil
	})
	return func(args []string, stdout, stderr io.Writer) int {
		return runCollect(defaultCollectors(), output, args, stdout, stderr)
	}
}

func runCollect(collectors []collect.Collector, output string, args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		_, _ = fmt.Fprintf(stderr, "wthost: collect: unexpected argument %q\n", args[0])
		return exitUsage
	}
	if output == "" && isTerminal(stdout) {
		_, _ = fmt.Fprintln(stderr, "wthost: collect: not writing JSON to a terminal; use -o FILE or redirect stdout")
		return exitUsage
	}

	s, err := collect.Run(context.Background(), resolveVersion(), collectors)
	if err == nil {
		if output == "" {
			err = snapshot.Write(stdout, s)
		} else {
			// Signals are only caught while writing, when there is a
			// temporary file to clean up.
			ctx, stop := interruptContext()
			err = writeSnapshotFile(ctx, output, s)
			if sig := stop(); sig != nil {
				if err != nil {
					_, _ = fmt.Fprintf(stderr, "wthost: collect: %v\n", err)
				}
				return dieFromSignal(sig)
			}
		}
		// This comes after the write, since printing to a closed pipe kills
		// the process.
		reportIncomplete(stderr, s)
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "wthost: collect: %v\n", err)
		return exitError
	}
	reportWarnings(stderr, s)
	return exitOK
}

// reportIncomplete prints the sections that could not be collected, which do
// not affect the exit code.
func reportIncomplete(stderr io.Writer, s *snapshot.Snapshot) {
	for _, name := range slices.Sorted(maps.Keys(s.Sections)) {
		if section := s.Sections[name]; section.Status != snapshot.StatusOK {
			_, _ = fmt.Fprintf(stderr, "wthost: collect: %s: %s: %s\n", name, section.Status, printable(section.Reason))
		}
	}
}

// printable returns s unchanged if it is safe to print on a terminal, and
// quoted and escaped otherwise. Parts of s may come from files that are not
// under the control of the user.
func printable(s string) string {
	for _, r := range s {
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			return strconv.Quote(s)
		}
	}
	return s
}

// reportWarnings prints how many warnings the sections contain, so that the
// user knows about them without opening the snapshot.
func reportWarnings(stderr io.Writer, s *snapshot.Snapshot) {
	count := 0
	var sections []string
	for _, name := range slices.Sorted(maps.Keys(s.Sections)) {
		if n := len(s.Sections[name].Warnings); n > 0 {
			count += n
			sections = append(sections, name)
		}
	}
	if count == 0 {
		return
	}

	noun := "warnings"
	if count == 1 {
		noun = "warning"
	}
	_, _ = fmt.Fprintf(stderr, "wthost: collect: snapshot written with %d %s, see \"warnings\" in: %s\n",
		count, noun, strings.Join(sections, ", "))
}

// interruptContext returns a context that is canceled by the first signal
// asking the process to stop, including the SIGHUP sent when an SSH
// connection drops. A second signal kills the process as usual, so that it
// can still be stopped while a write is blocked.
//
// The returned function ends the handling of signals and returns the signal
// that was received, or nil if there was none.
func interruptContext() (context.Context, func() os.Signal) {
	var signals []os.Signal
	for _, sig := range []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP} {
		// Catching an ignored signal would defeat tools such as nohup.
		if !signal.Ignored(sig) {
			signals = append(signals, sig)
		}
	}
	ch := make(chan os.Signal, 1)
	// Notify without a list would catch every signal.
	if len(signals) > 0 {
		signal.Notify(ch, signals...)
	}

	ctx, cancel := context.WithCancel(context.Background())
	var received os.Signal
	done := make(chan struct{})
	go func() {
		defer close(done)
		select {
		case received = <-ch:
			signal.Stop(ch)
			cancel()
		case <-ctx.Done():
		}
	}()

	return ctx, func() os.Signal {
		signal.Stop(ch)
		cancel()
		<-done
		// A signal that arrived just before the cancel may still be queued.
		if received == nil {
			select {
			case received = <-ch:
			default:
			}
		}
		return received
	}
}

// dieFromSignal ends the process with sig, which must no longer be caught. A
// shell only stops a loop or script on Ctrl-C if the command it was running
// was killed by the signal, so exiting normally is not enough.
func dieFromSignal(sig os.Signal) int {
	if s, ok := sig.(syscall.Signal); ok {
		_ = syscall.Kill(os.Getpid(), s)
		// The signal may be delivered to another thread a moment later.
		time.Sleep(time.Second)
	}
	return exitError
}

// isTerminal reports whether w is a character device other than the null
// device. That is close enough to a terminal check for deciding whether
// output would end up on somebody's screen.
func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	if err != nil || info.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	null, err := os.Stat(os.DevNull)
	return err != nil || !os.SameFile(info, null)
}

// writeSnapshotFile writes s to path with mode 0600. If ctx is canceled before
// the write is complete, path is left untouched.
func writeSnapshotFile(ctx context.Context, path string, s *snapshot.Snapshot) error {
	err := replaceFile(ctx, path, s)
	if err == nil {
		return nil
	}

	return fmt.Errorf("cannot write %s: %w", path, withoutPath(err))
}

// withoutPath returns the cause of an error from the os package. Those errors
// name the temporary file, which means nothing to the user.
func withoutPath(err error) error {
	var pathErr *fs.PathError
	var linkErr *os.LinkError
	switch {
	case errors.As(err, &pathErr):
		return pathErr.Err
	case errors.As(err, &linkErr):
		return linkErr.Err
	}
	return err
}

// replaceFile writes s to a temporary file that then replaces path. This way
// an existing file with looser permissions does not expose the new contents,
// and a failed write leaves the existing file intact.
func replaceFile(ctx context.Context, path string, s *snapshot.Snapshot) (err error) {
	// Renaming over a device such as /dev/null would replace the device
	// itself, which as root would damage the host.
	info, err := os.Lstat(path)
	if err == nil && !info.Mode().IsRegular() {
		return errors.New("exists and is not a regular file")
	}
	// A rename ignores the permissions of the file it replaces, and so does
	// root. A file made read-only is most likely meant to be kept.
	if err == nil && info.Mode().Perm()&0o200 == 0 {
		return errors.New("file is read-only")
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}

	// CreateTemp creates the file with mode 0600. It must be in the same
	// directory as path, since a rename cannot cross filesystems.
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".wthost-*")
	if err != nil {
		return fmt.Errorf("cannot create a temporary file in %s: %w", dir, withoutPath(err))
	}
	defer func() {
		if err != nil {
			_ = os.Remove(f.Name())
		}
	}()

	if err := snapshot.Write(f, s); err != nil {
		_ = f.Close()
		return err
	}
	// Without a sync, a crash shortly after the rename could leave an empty
	// file in place of the old one on some filesystems.
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return errors.New("interrupted")
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return fmt.Errorf("cannot replace the file: %w", withoutPath(err))
	}
	return nil
}
