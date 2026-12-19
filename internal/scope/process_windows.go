package scope

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/term"
)

func runProcess(cmd *exec.Cmd) error {
	// Console control events reach attached children too. Keep the wrapper alive
	// until the native child exits rather than exiting on the first Ctrl+C.
	signals := make(chan os.Signal, 4)
	signal.Notify(signals, os.Interrupt)
	defer signal.Stop(signals)
	terminal := false
	if f, ok := cmd.Stdin.(*os.File); ok {
		terminal = term.IsTerminal(int(f.Fd()))
	}
	if terminal {
		return cmd.Run()
	}
	// A job cleans up non-interactive descendant processes when the command exits.
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return fmt.Errorf("create process job: %w", err)
	}
	defer windows.CloseHandle(job)
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		return fmt.Errorf("configure process job: %w", err)
	}
	if err = cmd.Start(); err != nil {
		return err
	}
	process, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if err == nil {
		err = windows.AssignProcessToJobObject(job, process)
		windows.CloseHandle(process)
	}
	if err != nil {
		// A very short command can have exited before OpenProcess; reap it normally.
		if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
			return cmd.Wait()
		}
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return fmt.Errorf("attach command to cleanup job: %w", err)
	}
	return cmd.Wait()
}
func interruptedExitCode(e *exec.ExitError) int { return 130 }
func selectShell(override string) (string, error) {
	if override != "" {
		return exec.LookPath(override)
	}
	for _, name := range []string{"pwsh.exe", "powershell.exe", os.Getenv("COMSPEC"), "cmd.exe"} {
		if name != "" {
			if path, err := exec.LookPath(name); err == nil {
				return path, nil
			}
		}
	}
	return "", errors.New("no shell found; use --shell <path>")
}
