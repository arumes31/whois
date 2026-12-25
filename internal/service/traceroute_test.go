package service

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"whois/internal/utils"
)

func TestTraceroute_Cancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := Traceroute(ctx, "8.8.8.8", func(line string) {}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled traceroute error = %v, want context.Canceled", err)
	}
}

func TestTraceroute_InvalidTarget(t *testing.T) {
	if err := Traceroute(context.Background(), "invalid!target", func(line string) {}); err == nil {
		t.Fatal("invalid target returned nil error")
	}
}

// Mocking exec.Command via helper process
func TestTraceroute_Success(t *testing.T) {
	oldRunner := CommandRunner
	defer func() { CommandRunner = oldRunner }()

	CommandRunner = func(ctx context.Context, name string, args ...string) *exec.Cmd {
		cs := []string{"-test.run=TestHelperProcess", "--", name}
		cs = append(cs, args...)
		cmd := exec.Command(os.Args[0], cs...)
		cmd.Env = []string{"GO_WANT_HELPER_PROCESS=1", "HELPER_STDOUT=1 hop  1.1.1.1  1ms"}
		return cmd
	}

	lines := 0
	err := Traceroute(context.Background(), "8.8.8.8", func(line string) {
		lines++
	})
	if err != nil {
		t.Fatalf("mocked traceroute failed: %v", err)
	}
	if lines == 0 {
		t.Error("Expected output from traceroute")
	}
}

func TestTraceroute_ErrorStart(t *testing.T) {
	oldRunner := CommandRunner
	defer func() { CommandRunner = oldRunner }()

	CommandRunner = func(ctx context.Context, name string, args ...string) *exec.Cmd {
		return exec.Command("non-existent-command-12345")
	}

	failed := false
	err := Traceroute(context.Background(), "8.8.8.8", func(line string) {
		if strings.Contains(line, "Failed to start") {
			failed = true
		}
	})
	if err == nil {
		t.Fatal("command-start failure returned nil error")
	}
	if !failed {
		t.Error("Expected start failure")
	}
}

func TestTraceroute_Stderr(t *testing.T) {
	oldRunner := CommandRunner
	defer func() { CommandRunner = oldRunner }()

	CommandRunner = func(ctx context.Context, name string, args ...string) *exec.Cmd {
		cs := []string{"-test.run=TestHelperProcess", "--", name}
		cs = append(cs, args...)
		cmd := exec.Command(os.Args[0], cs...)
		cmd.Env = []string{"GO_WANT_HELPER_PROCESS=1", "HELPER_STDERR=Permission denied"}
		return cmd
	}

	hasError := false
	err := Traceroute(context.Background(), "8.8.8.8", func(line string) {
		if strings.Contains(line, "Error: Permission denied") {
			hasError = true
		}
	})
	if err == nil {
		t.Fatal("stderr-only traceroute returned nil error")
	}
	if !hasError {
		t.Error("Expected stderr output")
	}
}

func TestTracerouteDrainsStdoutAndStderrConcurrently(t *testing.T) {
	oldRunner := CommandRunner
	defer func() { CommandRunner = oldRunner }()

	CommandRunner = func(ctx context.Context, name string, args ...string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=TestHelperProcess", "--", name)
		cmd.Env = []string{"GO_WANT_HELPER_PROCESS=1", "HELPER_LARGE_STDERR=1"}
		return cmd
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	started := time.Now()
	foundHop := false
	err := Traceroute(ctx, "8.8.8.8", func(line string) {
		if strings.Contains(line, "1.1.1.1") {
			foundHop = true
		}
	})
	if err != nil {
		t.Fatalf("concurrent output traceroute failed: %v", err)
	}
	if elapsed := time.Since(started); elapsed >= 9*time.Second {
		t.Fatalf("traceroute blocked while draining process output for %v", elapsed)
	}
	if !foundHop {
		t.Fatal("traceroute lost stdout while draining a full stderr pipe")
	}
}

func TestTracerouteAppliesOperationTimeout(t *testing.T) {
	oldRunner := CommandRunner
	defer func() { CommandRunner = oldRunner }()

	CommandRunner = func(ctx context.Context, name string, args ...string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=TestHelperProcess", "--", name)
		cmd.Env = []string{"GO_WANT_HELPER_PROCESS=1", "HELPER_BLOCK=1"}
		return cmd
	}

	start := time.Now()
	timedOut := false
	err := tracerouteWithTimeout(context.Background(), "8.8.8.8", 50*time.Millisecond, func(line string) {
		if strings.Contains(line, "timed out") {
			timedOut = true
		}
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("bounded traceroute error = %v, want context.DeadlineExceeded", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("bounded traceroute took %v", elapsed)
	}
	if !timedOut {
		t.Fatal("bounded traceroute did not report its timeout")
	}
}

func TestToolOutputHidesInternalHops(t *testing.T) {
	allowPrivate := utils.GetAllowPrivateIPs()
	utils.SetAllowPrivateIPs(false)
	t.Cleanup(func() { utils.SetAllowPrivateIPs(allowPrivate) })
	oldPing, oldTrace := PingCommandRunner, CommandRunner
	defer func() { PingCommandRunner, CommandRunner = oldPing, oldTrace }()
	run := func(ctx context.Context, name string, args ...string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=TestHelperProcess", "--", name)
		cmd.Env = []string{"GO_WANT_HELPER_PROCESS=1", "HELPER_STDOUT= 1  192.168.1.1  1 ms", "HELPER_STDERR=From 10.0.0.1 icmp_seq=1 unreachable"}
		return cmd
	}
	PingCommandRunner, CommandRunner = run, run
	for name, tool := range map[string]func(func(string)) error{
		"ping":       func(show func(string)) error { return Ping(context.Background(), "1.1.1.1", 1, show) },
		"traceroute": func(show func(string)) error { return Traceroute(context.Background(), "1.1.1.1", show) },
	} {
		var lines []string
		if err := tool(func(line string) { lines = append(lines, line) }); err != nil {
			t.Fatal(err)
		}
		output := strings.Join(lines, "\n")
		if strings.Contains(output, "192.168.1.1") || strings.Contains(output, "10.0.0.1") || strings.Count(output, "internal address") != 2 {
			t.Errorf("%s output = %q, want both internal addresses hidden", name, output)
		}
	}
}

func TestHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS") != "1" {
		return
	}
	if out := os.Getenv("HELPER_STDOUT"); out != "" {
		_, _ = fmt.Fprintln(os.Stdout, out)
	}
	if err := os.Getenv("HELPER_STDERR"); err != "" {
		_, _ = fmt.Fprintln(os.Stderr, err)
	}
	if os.Getenv("HELPER_LARGE_STDERR") == "1" {
		for range 512 {
			_, _ = fmt.Fprintln(os.Stderr, strings.Repeat("x", 1024))
		}
		_, _ = fmt.Fprintln(os.Stdout, "1 hop  1.1.1.1  1ms")
	}
	if os.Getenv("HELPER_LONG_STDOUT") == "1" {
		_, _ = fmt.Fprint(os.Stdout, strings.Repeat("x", 2*1024*1024))
	}
	if os.Getenv("HELPER_BLOCK") == "1" {
		time.Sleep(10 * time.Second)
	}
	os.Exit(0)
}
