//go:build darwin

package cua

import (
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"os"
)

// Kernel start time prevents a recycled PID from authorizing another process.
// A zombie has already exited; Driver remains responsible for reaping it.
func processIdentity(pid int) (string, bool, error) {
	rows, err := unix.SysctlKinfoProcSlice("kern.proc.pid", pid)
	if err != nil {
		return "", false, errors.New("owned process identity query failed")
	}
	if len(rows) == 0 {
		return "", false, nil
	}
	if len(rows) != 1 || int(rows[0].Proc.P_pid) != pid || int(rows[0].Eproc.Ucred.Uid) != os.Getuid() {
		return "", false, errors.New("owned process identity is unavailable")
	}
	p := rows[0].Proc
	if p.P_stat == 5 {
		return "", false, nil
	}
	return fmt.Sprintf("%d:%d:%d", pid, p.P_starttime.Sec, p.P_starttime.Usec), true, nil
}
