//go:build darwin

package appleevents

import (
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"os"
)

// WorkerIdentity reads current-user kernel birth, never command-line matching.
func WorkerIdentity(pid int) (string, bool, error) {
	if pid <= 1 {
		return "", false, errors.New("invalid worker PID")
	}
	rows, e := unix.SysctlKinfoProcSlice("kern.proc.pid", pid)
	if e != nil {
		return "", false, e
	}
	if len(rows) == 0 {
		return "", false, nil
	}
	if len(rows) != 1 || int(rows[0].Proc.P_pid) != pid || int(rows[0].Eproc.Ucred.Uid) != os.Getuid() {
		return "", false, errors.New("worker identity unavailable")
	}
	p := rows[0].Proc
	if p.P_stat == 5 {
		return "", false, nil
	}
	return fmt.Sprintf("%d:%d:%d", pid, p.P_starttime.Sec, p.P_starttime.Usec), true, nil
}
