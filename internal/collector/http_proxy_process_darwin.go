//go:build darwin

package collector

import (
	"context"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"os"
	"strconv"
	"strings"
)

func ObserveHTTPProxyProcess(pid int) (HTTPProxyProcess, error) {
	rows, e := unix.SysctlKinfoProcSlice("kern.proc.pid", pid)
	if e != nil || len(rows) != 1 || int(rows[0].Proc.P_pid) != pid || int(rows[0].Eproc.Ucred.Uid) != os.Getuid() || rows[0].Proc.P_stat == 5 {
		return HTTPProxyProcess{}, errors.New("HTTP collector process identity unavailable")
	}
	p := rows[0]
	return HTTPProxyProcess{PID: pid, Identity: fmt.Sprintf("%d:%d:%d", pid, p.Proc.P_starttime.Sec, p.Proc.P_starttime.Usec), ProcessGroup: int(p.Eproc.Pgid)}, nil
}
func HTTPProxyOriginalAbsent(ctx context.Context, p HTTPProxyProcess) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if p.PID <= 1 || !strings.HasPrefix(p.Identity, strconv.Itoa(p.PID)+":") {
		return errors.New("HTTP collector process checkpoint invalid")
	}
	rows, e := unix.SysctlKinfoProcSlice("kern.proc.pid", p.PID)
	if e != nil || len(rows) > 1 {
		return errors.New("HTTP collector process observation failed")
	}
	if len(rows) == 1 && rows[0].Proc.P_stat != 5 {
		q := rows[0]
		id := fmt.Sprintf("%d:%d:%d", p.PID, q.Proc.P_starttime.Sec, q.Proc.P_starttime.Usec)
		if id == p.Identity {
			return errors.New("recorded HTTP collector process remains active")
		}
	}
	return nil
}
func VerifyHTTPProxyProcessAbsent(ctx context.Context, p HTTPProxyProcess) error {
	if p.ProcessGroup != p.PID {
		return errors.New("HTTP collector group checkpoint invalid")
	}
	if e := HTTPProxyOriginalAbsent(ctx, p); e != nil {
		return e
	}
	rows, e := unix.SysctlKinfoProcSlice("kern.proc.all")
	if e != nil || len(rows) == 0 || len(rows) > 65536 {
		return errors.New("HTTP collector process inventory unavailable")
	}
	for _, row := range rows {
		if row.Proc.P_stat != 5 && int(row.Eproc.Pgid) == p.ProcessGroup {
			return errors.New("HTTP collector process group remains active")
		}
	}
	if e := HTTPProxyOriginalAbsent(ctx, p); e != nil {
		return e
	}
	return ctx.Err()
}
