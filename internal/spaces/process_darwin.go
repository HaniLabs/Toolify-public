//go:build darwin

package spaces

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"

	"golang.org/x/sys/unix"
)

func CleanupSupported() bool               { return true }
func configureClientProcess(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} }
func hostClientIdentity(pid int) (string, bool, error) {
	rows, err := unix.SysctlKinfoProcSlice("kern.proc.pid", pid)
	if err != nil {
		return "", false, errors.New("Linux client kernel identity unavailable")
	}
	if len(rows) == 0 {
		return "", false, nil
	}
	if len(rows) != 1 || int(rows[0].Proc.P_pid) != pid || int(rows[0].Eproc.Ucred.Uid) != os.Getuid() {
		return "", false, errors.New("Linux client ownership unavailable")
	}
	if rows[0].Proc.P_stat == 5 {
		return "", false, nil
	}
	p := rows[0].Proc
	return fmt.Sprintf("%d:%d:%d", pid, p.P_starttime.Sec, p.P_starttime.Usec), true, nil
}
func clientOwnership(cmd *exec.Cmd, cfg Config, target Target) (*Ownership, error) {
	id, live, err := hostClientIdentity(cmd.Process.Pid)
	if err != nil || !live {
		return nil, errors.New("new Linux MCP client identity unavailable")
	}
	pgid, err := syscall.Getpgid(cmd.Process.Pid)
	if err != nil || pgid != cmd.Process.Pid {
		return nil, errors.New("Linux MCP client must own its process group")
	}
	return &Ownership{PID: cmd.Process.Pid, Identity: id, ProcessGroup: pgid, Home: cfg.Home, StateDir: cfg.StateDir, Binary: cfg.Binary, Target: target, HostOS: "darwin"}, nil
}
func checkHostCleanup(ctx context.Context, o *Ownership) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	processes := append([]ObserverOwnership{{PID: o.PID, Identity: o.Identity, ProcessGroup: o.ProcessGroup}}, o.Observers...)
	absent := func() error {
		for _, p := range processes {
			current, live, err := hostClientIdentity(p.PID)
			if err != nil {
				return err
			}
			if live && current == p.Identity {
				return errors.New("recorded Linux Cua client is still running")
			}
		}
		return nil
	}
	if err := absent(); err != nil {
		return err
	}
	rows, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil || len(rows) == 0 || len(rows) > 65536 {
		return errors.New("bounded host process inventory unavailable")
	}
	for _, p := range rows {
		for _, owned := range processes {
			if p.Proc.P_stat != 5 && int(p.Eproc.Pgid) == owned.ProcessGroup {
				return errors.New("Linux Cua client process group is still running")
			}
		}
	}
	if err := absent(); err != nil {
		return err
	}
	return ctx.Err()
}
