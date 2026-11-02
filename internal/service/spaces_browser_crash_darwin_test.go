//go:build darwin

package service

import (
	"fmt"
	"golang.org/x/sys/unix"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/cua"
)

func testSpacesProcessLive(p cua.OwnedProcess) bool {
	if p.PID < 2 {
		return false
	}
	rows, err := unix.SysctlKinfoProcSlice("kern.proc.pid", p.PID)
	if err != nil {
		panic(err)
	}
	if len(rows) == 0 {
		return false
	}
	if len(rows) != 1 {
		panic("ambiguous process")
	}
	r := rows[0].Proc
	return r.P_stat != 5 && fmt.Sprintf("%d:%d:%d", p.PID, r.P_starttime.Sec, r.P_starttime.Usec) == p.Identity
}
