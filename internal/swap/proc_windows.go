//go:build windows

package swap

import (
	"errors"
	"fmt"
	"log"
	"os/exec"
	"syscall"
	"time"
)

const (
	createNewProcessGroup = 0x00000200
	synchronize           = 0x00100000
	processTerminate      = 0x00000001
	waitObject0           = 0x00000000
	waitTimeout           = 0x00000102
	errInvalidParameter   = syscall.Errno(87) // OpenProcess on a pid that no longer exists
)

// detach starts cmd in its own process group so it is independent of
// molt-swap. No DETACHED_PROCESS: the app is a GUI/tray program and must not
// be forced console-less in ways that change its own child launches.
func detach(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createNewProcessGroup}
}

// waitForExit waits for pid to exit, terminating it after timeout.
func waitForExit(pid int, timeout time.Duration, lg *log.Logger) error {
	h, err := syscall.OpenProcess(synchronize|processTerminate, false, uint32(pid))
	if err != nil && !errors.Is(err, errInvalidParameter) {
		// Fall back to wait-only access: we just cannot kill it on timeout.
		lg.Printf("warning: OpenProcess(%d) with terminate right: %v", pid, err)
		h, err = syscall.OpenProcess(synchronize, false, uint32(pid))
	}
	if errors.Is(err, errInvalidParameter) {
		return nil // already gone
	}
	if err != nil {
		return fmt.Errorf("OpenProcess(%d): %w", pid, err)
	}
	defer syscall.CloseHandle(h)

	if ok, err := waitHandle(h, timeout); ok || err != nil {
		return err
	}
	lg.Printf("pid %d still running after %s; terminating it", pid, timeout)
	if err := syscall.TerminateProcess(h, 1); err != nil {
		lg.Printf("warning: TerminateProcess(%d): %v", pid, err)
	}
	if ok, err := waitHandle(h, killGrace); ok || err != nil {
		return err
	}
	return fmt.Errorf("pid %d did not exit even after being terminated", pid)
}

// waitHandle reports whether the process handle became signaled (exited).
func waitHandle(h syscall.Handle, d time.Duration) (bool, error) {
	ev, err := syscall.WaitForSingleObject(h, uint32(d.Milliseconds()))
	switch ev {
	case waitObject0:
		return true, nil
	case waitTimeout:
		return false, nil
	}
	return false, fmt.Errorf("WaitForSingleObject: %v", err)
}
