//go:build !windows

package scope

import (
	"errors"
	"golang.org/x/term"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
)

func runProcess(cmd *exec.Cmd) error {
	terminal := false
	if f, ok := cmd.Stdin.(*os.File); ok {
		terminal = term.IsTerminal(int(f.Fd()))
	}
	// Interactive children retain the foreground terminal process group. Otherwise
	// isolate the group so wrapper-directed signals reach the entire command tree.
	if !terminal {
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	}
	signals := make(chan os.Signal, 8)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(signals)
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan struct{})
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			select {
			case s := <-signals:
				if terminal {
					if s != os.Interrupt {
						_ = cmd.Process.Signal(s)
					}
				} else if sig, ok := s.(syscall.Signal); ok {
					_ = syscall.Kill(-cmd.Process.Pid, sig)
				}
			case <-done:
				return
			}
		}
	}()
	err := cmd.Wait()
	close(done)
	<-stopped
	if !terminal {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	return err
}
func interruptedExitCode(e *exec.ExitError) int {
	if s, ok := e.Sys().(syscall.WaitStatus); ok && s.Signaled() {
		return 128 + int(s.Signal())
	}
	return 1
}
func selectShell(override string) (string, error) {
	if override != "" {
		return exec.LookPath(override)
	}
	if shell := os.Getenv("SHELL"); shell != "" {
		if p, e := exec.LookPath(shell); e == nil {
			return p, nil
		}
	}
	if p, e := exec.LookPath("sh"); e == nil {
		return p, nil
	}
	return "", errors.New("no shell found; use --shell <path>")
}
