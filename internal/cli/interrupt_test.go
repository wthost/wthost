package cli

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"testing"
	"time"
)

// interruptHelperEnv makes TestInterruptContextSecondSignalKills act as the
// process under test.
const interruptHelperEnv = "WTHOST_TEST_INTERRUPT_HELPER"

func TestInterruptContextSecondSignalKills(t *testing.T) {
	if os.Getenv(interruptHelperEnv) != "" {
		ctx, stop := interruptContext()
		defer stop()
		fmt.Println("ready")
		<-ctx.Done()
		fmt.Println("canceled")
		// Stands in for a write that is blocked.
		time.Sleep(time.Minute)
		return
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestInterruptContextSecondSignalKills$")
	cmd.Env = append(os.Environ(), interruptHelperEnv+"=1")
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	// Ends the test if the helper cannot be stopped with SIGTERM.
	timeout := time.AfterFunc(10*time.Second, func() { _ = cmd.Process.Kill() })
	defer timeout.Stop()

	lines := bufio.NewScanner(out)
	expect := func(want string) {
		t.Helper()
		if !lines.Scan() || lines.Text() != want {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			t.Fatalf("helper printed %q, want %q", lines.Text(), want)
		}
	}
	expect("ready")
	_ = cmd.Process.Signal(syscall.SIGTERM)
	expect("canceled")

	// The handler is removed shortly after the context is canceled, so the
	// second signal may have to be repeated.
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(done)
	}()
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for running := true; running; {
		select {
		case <-tick.C:
			_ = cmd.Process.Signal(syscall.SIGTERM)
		case <-done:
			running = false
		}
	}
	status := cmd.ProcessState.Sys().(syscall.WaitStatus)
	if !status.Signaled() || status.Signal() != syscall.SIGTERM {
		t.Errorf("helper ended with %v, want it killed by SIGTERM", cmd.ProcessState)
	}
}

func TestInterruptContextReturnsSignal(t *testing.T) {
	t.Run("none", func(t *testing.T) {
		_, stop := interruptContext()
		if sig := stop(); sig != nil {
			t.Errorf("stop() = %v, want nil", sig)
		}
	})

	t.Run("received", func(t *testing.T) {
		ctx, stop := interruptContext()
		if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(10 * time.Second):
			t.Fatal("the signal did not cancel the context")
		}
		if sig := stop(); sig != syscall.SIGTERM {
			t.Errorf("stop() = %v, want %v", sig, syscall.SIGTERM)
		}
	})
}

func TestDieFromSignal(t *testing.T) {
	if os.Getenv(interruptHelperEnv) != "" {
		os.Exit(dieFromSignal(syscall.SIGTERM))
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestDieFromSignal$")
	cmd.Env = append(os.Environ(), interruptHelperEnv+"=1")
	if err := cmd.Run(); err == nil {
		t.Fatal("helper succeeded, want it killed by SIGTERM")
	}
	status := cmd.ProcessState.Sys().(syscall.WaitStatus)
	if !status.Signaled() || status.Signal() != syscall.SIGTERM {
		t.Errorf("helper ended with %v, want it killed by SIGTERM", cmd.ProcessState)
	}
}

func TestInterruptContextKeepsIgnoredSignals(t *testing.T) {
	ignoreSignals(t, syscall.SIGHUP)

	ctx, stop := interruptContext()
	defer stop()
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ctx.Done():
		t.Error("an ignored SIGHUP canceled the context")
	case <-time.After(100 * time.Millisecond):
	}
}

func TestInterruptContextAllSignalsIgnored(t *testing.T) {
	ignoreSignals(t, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)

	ctx, stop := interruptContext()
	defer stop()
	// SIGWINCH is sent when a terminal is resized and is harmless.
	if err := syscall.Kill(os.Getpid(), syscall.SIGWINCH); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ctx.Done():
		t.Error("an unrelated signal canceled the context")
	case <-time.After(100 * time.Millisecond):
	}
}

// ignoreSignals ignores the given signals until the test ends.
func ignoreSignals(t *testing.T, signals ...os.Signal) {
	t.Helper()
	signal.Ignore(signals...)
	t.Cleanup(func() {
		// signal.Reset alone would leave signal.Ignored returning true; only
		// Notify clears that.
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, signals...)
		signal.Stop(ch)
	})
}
