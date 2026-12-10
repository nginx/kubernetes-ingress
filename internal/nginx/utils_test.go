package nginx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	nic_glog "github.com/nginx/kubernetes-ingress/internal/logger/glog"
	"github.com/nginx/kubernetes-ingress/internal/logger/levels"
)

const helperProcessEnv = "NIC_NGINX_TEST_HELPER_PROCESS"

// TestHelperProcess is not a real test: the other tests re-run the test binary
// with helperProcessEnv set to get a child process that needs no shell or tools.
func TestHelperProcess(_ *testing.T) {
	if os.Getenv(helperProcessEnv) != "1" {
		return
	}
	args := os.Args
	for i, a := range args {
		if a == "--" {
			args = args[i+1:]
			break
		}
	}
	switch args[0] {
	case "fail":
		fmt.Fprint(os.Stderr, strings.Join(args[1:], "|"))
		os.Exit(3)
	case "sleep":
		time.Sleep(time.Minute)
	}
	os.Exit(0)
}

func helperArgs(args ...string) []string {
	return append([]string{"-test.run=^TestHelperProcess$", "--"}, args...)
}

func TestRunCommandSucceeds(t *testing.T) {
	t.Setenv(helperProcessEnv, "1")
	l := slog.New(nic_glog.New(io.Discard, &nic_glog.Options{Level: levels.LevelInfo}))

	if err := runCommand(l, os.Args[0], helperArgs("ok")...); err != nil {
		t.Fatalf("runCommand() returned error: %v", err)
	}
}

func TestRunCommandPassesArgsWithoutShell(t *testing.T) {
	t.Setenv(helperProcessEnv, "1")
	l := slog.New(nic_glog.New(io.Discard, &nic_glog.Options{Level: levels.LevelInfo}))

	err := runCommand(l, os.Args[0], helperArgs("fail", "$HOME", "a; echo injected")...)
	if err == nil {
		t.Fatal("runCommand() returned nil for a command that exits with 3")
	}
	if !strings.Contains(err.Error(), "$HOME|a; echo injected") {
		t.Errorf("arguments were not passed verbatim, got error: %v", err)
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 3 {
		t.Errorf("runCommand() error = %v, want exit status 3", err)
	}
}

func TestRunCommandFailsForMissingBinary(t *testing.T) {
	t.Parallel()
	l := slog.New(nic_glog.New(io.Discard, &nic_glog.Options{Level: levels.LevelInfo}))

	if err := runCommand(l, "/nonexistent/nginx", "-s", "reload"); err == nil {
		t.Fatal("runCommand() returned nil for a missing binary")
	}
}

func TestTerminateProcessSendsSIGTERM(t *testing.T) {
	t.Setenv(helperProcessEnv, "1")
	cmd := exec.CommandContext(context.Background(), os.Args[0], helperArgs("sleep")...) //nolint:gosec // G204: re-runs the test binary as a helper process
	if err := cmd.Start(); err != nil {
		t.Fatalf("failed to start helper process: %v", err)
	}

	if err := terminateProcess(cmd.Process.Pid); err != nil {
		t.Fatalf("terminateProcess() returned error: %v", err)
	}

	err := cmd.Wait()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("helper process exited with %v, want termination by a signal", err)
	}
	status, ok := exitErr.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != syscall.SIGTERM {
		t.Errorf("helper process exit status = %v, want killed by SIGTERM", exitErr)
	}
}

func TestTerminateProcessRejectsInvalidPID(t *testing.T) {
	t.Parallel()
	// kill(0) signals the whole process group and kill(-1) every process we can signal.
	for _, pid := range []int{0, -1} {
		if err := terminateProcess(pid); err == nil {
			t.Errorf("terminateProcess(%d) returned nil, want error", pid)
		}
	}
}
