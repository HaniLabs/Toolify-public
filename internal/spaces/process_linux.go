//go:build linux

package spaces

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/linuxproc"
)

func CleanupSupported() bool               { return true }
func configureClientProcess(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} }

type hostProcess struct {
	start string
	group int
	live  bool
}

func parseHostProcess(raw []byte, pid int) (hostProcess, error) {
	p, err := linuxproc.ParseStat(raw, pid)
	return hostProcess{start: p.Start, group: p.Group, live: p.Live}, err
}
func readHostProcess(pid int, requireOwner bool) (hostProcess, error) {
	p, err := linuxproc.Read(pid, requireOwner, false)
	return hostProcess{start: p.Start, group: p.Group, live: p.Live}, err
}
func hostBootID() (string, error)                      { return linuxproc.BootID() }
func hostClientIdentity(pid int) (string, bool, error) { return linuxproc.Identity(pid) }

func clientOwnership(cmd *exec.Cmd, cfg Config, target Target) (*Ownership, error) {
	pid := cmd.Process.Pid
	id, live, err := hostClientIdentity(pid)
	if err != nil || !live {
		return nil, errors.New("new Linux MCP client identity unavailable")
	}
	p, err := readHostProcess(pid, true)
	if err != nil || !p.live || p.group != pid {
		return nil, errors.New("Linux MCP client must own its process group")
	}
	// Recheck birth identity after the group check; never accept just a PID.
	again, live, err := hostClientIdentity(pid)
	if err != nil || !live || again != id {
		return nil, errors.New("Linux MCP client identity changed")
	}
	return &Ownership{PID: pid, Identity: id, ProcessGroup: pid, Home: cfg.Home, StateDir: cfg.StateDir, Binary: cfg.Binary, Target: target, HostOS: "linux"}, nil
}

func checkHostCleanup(ctx context.Context, o *Ownership) error {
	processes := append([]ObserverOwnership{{PID: o.PID, Identity: o.Identity, ProcessGroup: o.ProcessGroup}}, o.Observers...)
	absent := func() error {
		for _, p := range processes {
			if err := ctx.Err(); err != nil {
				return err
			}
			// Require the recorded Linux birth-identity format, including boot ID.
			parts := strings.Split(p.Identity, ":")
			if len(parts) != 3 || parts[0] != strconv.Itoa(p.PID) || !bootID.MatchString(parts[1]) {
				return errors.New("recorded Linux client birth identity invalid")
			}
			if ticks, err := strconv.ParseUint(parts[2], 10, 64); err != nil || ticks == 0 || strconv.FormatUint(ticks, 10) != parts[2] {
				return errors.New("recorded Linux client start time invalid")
			}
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
	proc, err := os.Open("/proc")
	if err != nil {
		return err
	}
	defer proc.Close()
	names, err := proc.Readdirnames(65537)
	if (err != nil && err != io.EOF) || len(names) == 0 || len(names) > 65536 {
		return errors.New("bounded host process inventory unavailable")
	}
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		pid, err := strconv.Atoi(name)
		if err != nil || pid < 1 {
			continue
		}
		p, err := readHostProcess(pid, false)
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
			continue // Process exited during inventory.
		}
		if err != nil {
			return errors.New("host process inventory incomplete")
		}
		for _, owned := range processes {
			if p.live && p.group == owned.ProcessGroup {
				return errors.New("Linux Cua client process group is still running")
			}
		}
	}
	// /proc enumeration is not an atomic snapshot: a helper could fork and
	// exit while its stat is being read, leaving a new member outside names.
	// A signal-zero kernel group query closes that gap without sending a
	// signal. Conservatively retain the fence even for an unreaped zombie-only
	// group; a second inventory alone could miss the same replacement race.
	for _, owned := range processes {
		if owned.ProcessGroup <= 1 {
			return errors.New("recorded Linux client process group invalid")
		}
		if err := syscall.Kill(-owned.ProcessGroup, 0); err != syscall.ESRCH {
			return errors.New("Linux Cua client process group is still running or unavailable")
		}
	}
	return absent()
}
