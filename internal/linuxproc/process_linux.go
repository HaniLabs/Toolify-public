//go:build linux

// Package linuxproc supplies bounded local kernel observations. It never sends
// a signal or changes a process; callers still enforce their own ownership scope.
package linuxproc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

var bootPattern = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)

type Process struct {
	PID, Parent, Group int
	Start              string
	Live               bool
	UID                uint32
	Command            []byte
}

func ParseStat(raw []byte, pid int) (Process, error) {
	bad := errors.New("Linux process kernel stat invalid")
	text := string(raw)
	end := strings.LastIndexByte(text, ')')
	if !strings.HasPrefix(text, strconv.Itoa(pid)+" (") || end < 0 {
		return Process{}, bad
	}
	f := strings.Fields(text[end+1:])
	if len(f) < 20 || len(f[0]) != 1 {
		return Process{}, bad
	}
	parent, err := strconv.Atoi(f[1])
	if err != nil || parent < 0 {
		return Process{}, bad
	}
	group, err := strconv.Atoi(f[2])
	if err != nil || group < 0 {
		return Process{}, bad
	}
	start, err := strconv.ParseUint(f[19], 10, 64)
	if err != nil || strconv.FormatUint(start, 10) != f[19] {
		return Process{}, bad
	}
	return Process{PID: pid, Parent: parent, Group: group, Start: f[19], Live: f[0] != "Z" && f[0] != "X" && f[0] != "x"}, nil
}

func readAt(dir *os.File, name string, limit int64) ([]byte, error) {
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "process-"+name)
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, errors.New("Linux process metadata exceeds bound")
	}
	return raw, nil
}

func Read(pid int, requireOwner, command bool) (Process, error) {
	// An open proc directory cannot be substituted by a recycled numeric PID.
	dir, err := os.Open("/proc/" + strconv.Itoa(pid))
	if err != nil {
		return Process{}, err
	}
	defer dir.Close()
	info, err := dir.Stat()
	if err != nil {
		return Process{}, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || (requireOwner && stat.Uid != uint32(os.Getuid())) {
		return Process{}, errors.New("Linux process ownership unavailable")
	}
	raw, err := readAt(dir, "stat", 8192)
	if err != nil {
		return Process{}, err
	}
	p, err := ParseStat(raw, pid)
	if err != nil {
		return Process{}, err
	}
	p.UID = stat.Uid
	if command && p.Live {
		p.Command, err = readAt(dir, "cmdline", 64<<10)
		if err != nil {
			return Process{}, err
		}
		raw, err = readAt(dir, "stat", 8192)
		if err != nil {
			return Process{}, err
		}
		again, err := ParseStat(raw, pid)
		if err != nil || again.Start != p.Start || again.Group != p.Group || again.Parent != p.Parent || !again.Live {
			return Process{}, errors.New("Linux process changed during observation")
		}
	}
	return p, nil
}

func BootID() (string, error) {
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	id := strings.TrimSpace(string(b))
	if err != nil || !bootPattern.MatchString(id) {
		return "", errors.New("Linux host boot identity unavailable")
	}
	return id, nil
}
func Identity(pid int) (string, bool, error) {
	boot, err := BootID()
	if err != nil {
		return "", false, err
	}
	p, err := Read(pid, true, false)
	if Gone(err) {
		return "", false, nil
	}
	if err != nil || !p.Live {
		return "", false, err
	}
	return fmt.Sprintf("%d:%s:%s", pid, boot, p.Start), true, nil
}
func ValidIdentity(pid int, identity string) bool {
	parts := strings.Split(identity, ":")
	if len(parts) != 3 || parts[0] != strconv.Itoa(pid) || !bootPattern.MatchString(parts[1]) {
		return false
	}
	n, err := strconv.ParseUint(parts[2], 10, 64)
	return err == nil && n > 0 && strconv.FormatUint(n, 10) == parts[2]
}
func Gone(err error) bool { return errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ESRCH) }

func Inventory(ctx context.Context, command bool) ([]Process, error) {
	proc, err := os.Open("/proc")
	if err != nil {
		return nil, err
	}
	defer proc.Close()
	names, err := proc.Readdirnames(65537)
	if (err != nil && err != io.EOF) || len(names) == 0 || len(names) > 65536 {
		return nil, errors.New("bounded Linux process inventory unavailable")
	}
	var rows []Process
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		pid, err := strconv.Atoi(name)
		if err != nil || pid < 1 {
			continue
		}
		p, err := Read(pid, false, command)
		if Gone(err) {
			continue
		}
		if err != nil {
			return nil, errors.New("Linux process inventory incomplete")
		}
		rows = append(rows, p)
	}
	return rows, nil
}

func GroupAbsent(group int) error {
	if group <= 1 {
		return errors.New("Linux process group invalid")
	}
	// Signal zero queries kernel existence without delivering a signal. This
	// also retains the fence for zombie-only groups until they have been reaped.
	if err := syscall.Kill(-group, 0); err != syscall.ESRCH {
		return errors.New("Linux process group remains present or unavailable")
	}
	return nil
}
