//go:build !windows

package swap

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"time"
)

// detach starts cmd in its own session so it is independent of molt-swap.
func detach(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}

// waitForExit waits for pid to exit, SIGKILLing it after timeout.
func waitForExit(pid int, timeout time.Duration, lg *log.Logger) error {
	if waitGone(pid, timeout) {
		return nil
	}
	lg.Printf("pid %d still running after %s; killing it", pid, timeout)
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
		lg.Printf("warning: kill %d: %v", pid, err)
	}
	if waitGone(pid, killGrace) {
		return nil
	}
	return fmt.Errorf("pid %d did not exit even after being killed", pid)
}

func waitGone(pid int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		if !alive(pid) {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func alive(pid int) bool {
	if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
		return false
	}
	// EPERM also means it exists. A zombie still answers kill(0) until its
	// parent reaps it, but it has exited and holds no files.
	return !zombie(pid)
}

// zombie reports whether /proc says pid is a zombie (Linux only; false where
// /proc is unavailable).
func zombie(pid int) bool {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return false
	}
	// Format: "pid (comm) S ..."; comm may contain spaces/parens.
	i := bytes.LastIndexByte(b, ')')
	return i >= 0 && i+2 < len(b) && b[i+2] == 'Z'
}
