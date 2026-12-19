//go:build !windows

package scope

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestWrapperForwardsTermination(t *testing.T) {
	t.Setenv("SCOPE_TEST_HELPER", "1")
	ready := filepath.Join(t.TempDir(), "ready")
	t.Setenv("SCOPE_TEST_READY", ready)
	exe, _ := os.Executable()
	wrapper := exec.Command(exe, "--wrapper")
	wrapper.Env = os.Environ()
	if e := wrapper.Start(); e != nil {
		t.Fatal(e)
	}
	defer wrapper.Process.Kill()
	var pid int
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		b, _ := os.ReadFile(ready)
		pid, _ = strconv.Atoi(strings.TrimSpace(string(b)))
		if pid > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if pid == 0 {
		t.Fatal("child did not start")
	}
	defer syscall.Kill(pid, syscall.SIGKILL)
	if e := wrapper.Process.Signal(syscall.SIGTERM); e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() { done <- wrapper.Wait() }()
	select {
	case e := <-done:
		if e == nil {
			t.Fatal("expected terminated command status")
		}
		if x, ok := e.(*exec.ExitError); !ok || x.ExitCode() != 143 {
			t.Fatalf("expected propagated SIGTERM status, got %v", e)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("wrapper failed to terminate child")
	}
}
