//go:build darwin

package collector

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

func ProcessTreeAvailable() bool { return true }
func processInventory(root int, identity string) ([]processRow, error) {
	check := func() error {
		rows, err := unix.SysctlKinfoProcSlice("kern.proc.pid", root)
		if err != nil || len(rows) != 1 {
			return errors.New("bound process kernel identity unavailable")
		}
		p := rows[0]
		if int(p.Eproc.Ucred.Uid) != os.Getuid() || p.Proc.P_stat == 5 || fmt.Sprintf("%d:%d:%d", p.Proc.P_pid, p.Proc.P_starttime.Sec, p.Proc.P_starttime.Usec) != identity {
			return errors.New("bound process kernel identity mismatch")
		}
		return nil
	}
	if err := check(); err != nil {
		return nil, err
	}
	rows, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil || len(rows) > 65536 {
		return nil, errors.New("bounded kernel process inventory unavailable")
	}
	out := []processRow{}
	for _, p := range rows {
		if int(p.Eproc.Ucred.Uid) != os.Getuid() || p.Proc.P_stat == 5 {
			continue
		}
		out = append(out, processRow{PID: int(p.Proc.P_pid), Parent: int(p.Eproc.Ppid), State: int(p.Proc.P_stat), Identity: fmt.Sprintf("%d:%d:%d", p.Proc.P_pid, p.Proc.P_starttime.Sec, p.Proc.P_starttime.Usec), Born: p.Proc.P_starttime.Sec*1000000 + int64(p.Proc.P_starttime.Usec)})
	}
	if err := check(); err != nil {
		return nil, err
	}
	return out, nil
}
