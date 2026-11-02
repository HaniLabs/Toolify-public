//go:build darwin

package cua

import (
	"os"
	"os/exec"
	"syscall"
)

// The pinned Python CLI wrapper waits for a native child. Put the diagnostic
// alone in a process group so cancellation also ends that owned child.
func configureHostProbe(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return os.ErrProcessDone
		}
		if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err == syscall.ESRCH {
			return os.ErrProcessDone
		} else {
			return err
		}
	}
}
