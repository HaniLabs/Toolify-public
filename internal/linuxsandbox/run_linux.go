//go:build linux && (arm64 || amd64)

package linuxsandbox

import (
	"bytes"
	"context"
	"debug/elf"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const launch = `set -eu
ulimit -S -t "$1"
ulimit -H -t "$1"
ulimit -S -n 128
ulimit -H -n 128
ulimit -S -c 0
ulimit -H -c 0
[ "$(ulimit -H -t)" = "$1" ]
[ "$(ulimit -S -t)" = "$1" ]
[ "$(ulimit -H -n)" = 128 ]
[ "$(ulimit -S -n)" = 128 ]
[ "$(ulimit -H -c)" = 0 ]
[ "$(ulimit -S -c)" = 0 ]
printf 'limits-ready\n' >&6
exec 6>&-
shift
exec /usr/bin/bwrap "$@"
`

func run(parent context.Context, cfg Config) (result Result, err error) {
	result.ExitCode = -1
	if cfg.CPUSeconds < 1 || cfg.CPUSeconds > 120 || cfg.Wall <= 0 || cfg.Wall > 120*time.Second || cfg.MemoryMiB < 32 || cfg.MemoryMiB > 1024 || len(cfg.Input) > 1<<20 || len(cfg.Arguments) > 32 || len(cfg.Environment) > 16 {
		return result, errors.New("invalid Linux execution limits")
	}
	program, e := filepath.EvalSymlinks(cfg.Program)
	if e != nil || !filepath.IsAbs(program) {
		return result, errors.New("absolute executable required")
	}
	executable, e := elf.Open(program)
	if e != nil {
		return result, e
	}
	defer executable.Close()
	for _, p := range executable.Progs {
		if p.Type == elf.PT_INTERP {
			return result, errors.New("Linux sandbox requires a static executable")
		}
	}
	bwrap, e := os.Stat("/usr/bin/bwrap")
	if e != nil || !bwrap.Mode().IsRegular() || bwrap.Mode()&os.ModeSetuid != 0 {
		return result, errors.New("non-setuid /usr/bin/bwrap required")
	}
	ticks, e := clockTicks()
	if e != nil {
		return result, e
	}
	group, e := newExecutionGroup(cfg.CgroupRoot, cfg.MemoryMiB)
	if e != nil {
		return result, fmt.Errorf("Linux cgroup setup: %w", e)
	}
	defer func() {
		if cleanupErr := group.close(); cleanupErr != nil {
			result.Output = nil
			err = errors.Join(err, fmt.Errorf("Linux cgroup cleanup: %w", cleanupErr))
		}
	}()
	ctx, cancel := context.WithTimeout(parent, cfg.Wall)
	defer cancel()
	// Private descriptors are consumed by trusted setup, closed before exec.
	fd, e := unix.MemfdCreate("workflow-seccomp", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if e != nil {
		return result, e
	}
	policy := os.NewFile(uintptr(fd), "seccomp")
	defer policy.Close()
	if _, e = policy.Write(filter()); e != nil {
		return result, e
	}
	if _, e = policy.Seek(0, 0); e != nil {
		return result, e
	}
	if _, e = unix.FcntlInt(policy.Fd(), unix.F_ADD_SEALS, unix.F_SEAL_WRITE|unix.F_SEAL_GROW|unix.F_SEAL_SHRINK|unix.F_SEAL_SEAL); e != nil {
		return result, e
	}
	infoR, infoW, e := os.Pipe()
	if e != nil {
		return result, e
	}
	defer infoR.Close()
	defer infoW.Close()
	blockR, blockW, e := os.Pipe()
	if e != nil {
		return result, e
	}
	defer blockR.Close()
	defer blockW.Close()
	readyR, readyW, e := os.Pipe()
	if e != nil {
		return result, e
	}
	defer readyR.Close()
	defer readyW.Close()
	// The proc monitor enforces the declared CPU budget. Give the kernel a
	// one-second higher emergency ceiling: RLIMIT_CPU is tick-quantized and
	// may kill just below its integer boundary, obscuring final accounting.
	result.KernelCPUCeilingSeconds = cfg.CPUSeconds + 1
	args := []string{"-c", launch, "linux-example-limits", strconv.Itoa(cfg.CPUSeconds + 1),
		"--unshare-user", "--unshare-pid", "--unshare-net", "--unshare-ipc", "--unshare-uts", "--unshare-cgroup",
		"--as-pid-1", "--die-with-parent", "--new-session", "--disable-userns", "--cap-drop", "ALL",
		"--clearenv", "--setenv", "LANG", "C", "--setenv", "TZ", "UTC",
		"--ro-bind", program, "/program", "--dir", "/dev", "--ro-bind", "/dev/null", "/dev/null", "--ro-bind", "/dev/urandom", "/dev/urandom",
		"--seccomp", "3", "--info-fd", "4", "--block-fd", "5"}
	if cfg.BrokerSocket != "" {
		socket, e := filepath.EvalSymlinks(cfg.BrokerSocket)
		if e != nil || !filepath.IsAbs(socket) {
			return result, errors.New("absolute broker socket required")
		}
		st, e := os.Stat(socket)
		if e != nil || st.Mode()&os.ModeSocket == 0 {
			return result, errors.New("broker must be a Unix socket")
		}
		args = append(args, "--dir", "/run", "--ro-bind", socket, "/run/workflow.sock")
	}
	for _, v := range cfg.Environment {
		key, value, ok := strings.Cut(v, "=")
		if !ok || !strings.HasPrefix(key, "WORKFLOW_") || len(key) > 128 || len(value) > 4096 || strings.ContainsAny(key, "\x00\n") || strings.ContainsRune(value, 0) {
			return result, errors.New("only bounded workflow environment values supported")
		}
		args = append(args, "--setenv", key, value)
	}
	for _, a := range cfg.Arguments {
		if len(a) > 4096 || strings.ContainsRune(a, 0) {
			return result, errors.New("invalid executable argument")
		}
	}
	args = append(args, "--remount-ro", "/", "--chdir", "/", "--", "/program")
	args = append(args, cfg.Arguments...)
	cmd := exec.CommandContext(ctx, "/bin/sh", args...)
	// clone3 places the trusted launcher in its private cgroup atomically.
	// The blocked sandbox child inherits it; no numeric PID migration race.
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: group.fd}
	cmd.Env = []string{"LANG=C", "TZ=UTC"}
	cmd.Dir = "/"
	cmd.ExtraFiles = []*os.File{policy, infoW, blockR, readyW}
	cmd.Stdin = bytes.NewReader(cfg.Input)
	out := &cappedBuffer{limit: 1 << 20}
	stderr := &cappedBuffer{limit: 8192}
	cmd.Stdout = out
	cmd.Stderr = stderr
	cmd.WaitDelay = 2 * time.Second
	if e = cmd.Start(); e != nil {
		return result, e
	}
	result.CgroupLimitsApplied = true
	infoW.Close()
	blockR.Close()
	readyW.Close()
	waited := false
	defer func() {
		if !waited {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
		result.Stderr = stderr.String()
	}()
	receipt, e := io.ReadAll(io.LimitReader(readyR, 64))
	result.LimitsApplied = e == nil && string(receipt) == "limits-ready\n"
	if !result.LimitsApplied {
		return result, errors.New("Linux hard-limit setup failed")
	}
	var info map[string]uint64
	raw, e := io.ReadAll(io.LimitReader(infoR, 8193))
	if e != nil || len(raw) > 8192 || json.Unmarshal(raw, &info) != nil || info["child-pid"] < 2 {
		return result, errors.New("Bubblewrap child identity receipt unavailable")
	}
	result.ChildPID = int(info["child-pid"])
	result.Namespaces = map[string]uint64{}
	for _, name := range []string{"cgroup", "ipc", "mnt", "net", "pid", "uts"} {
		inode := info[name+"-namespace"]
		st, e := os.Stat("/proc/self/ns/" + name)
		if e != nil || inode == 0 || st.Sys().(*syscall.Stat_t).Ino == inode {
			return result, errors.New("required namespace was not isolated")
		}
		result.Namespaces[name] = inode
	}
	pidfd, e := unix.PidfdOpen(result.ChildPID, 0)
	if e != nil {
		return result, e
	}
	defer unix.Close(pidfd)
	baseline, e := usage(result.ChildPID, ticks)
	if e != nil || baseline.parent != cmd.Process.Pid {
		return result, errors.New("sandbox child does not belong to this launcher")
	}
	// Do not release the child until a PID-reuse-safe kill handle is installed.
	watchCtx, stopWatch := context.WithCancel(context.Background())
	defer stopWatch()
	watched := make(chan watchResult, 1)
	go func() { watched <- watch(watchCtx, pidfd, result.ChildPID, baseline.start, ticks, cfg) }()
	if _, e = blockW.Write([]byte{1}); e != nil {
		stopWatch()
		<-watched
		return result, e
	}
	blockW.Close()
	e = cmd.Wait()
	waited = true
	stopWatch()
	w := <-watched
	dead := []unix.PollFd{{Fd: int32(pidfd), Events: unix.POLLIN}}
	if n, pollErr := pollProcess(dead, 2000); pollErr != nil || n != 1 || dead[0].Revents&unix.POLLIN == 0 {
		_ = unix.PidfdSendSignal(pidfd, unix.SIGKILL, nil, 0)
		return result, errors.New("sandbox child closure could not be verified")
	}
	result.ChildExited = true
	result.ExitCode = cmd.ProcessState.ExitCode()
	result.CPUExceeded = w.cpu
	result.MemoryExceeded = w.memory
	result.MonitorError = w.err
	result.Samples = w.samples
	result.PeakResidentBytes = w.peak
	result.SampledResidentBytes = w.peak
	finalUsage, finalErr := group.usage()
	if finalErr != nil {
		return result, fmt.Errorf("Linux final cgroup accounting: %w", finalErr)
	}
	result.UserCPUMS = int64(finalUsage.user / 1000)
	result.SystemCPUMS = int64(finalUsage.system / 1000)
	result.CPUTimeMS = int64(finalUsage.total / 1000)
	result.CgroupPeakBytes = finalUsage.peak
	result.MemoryExceeded = result.MemoryExceeded || finalUsage.oom > 0
	result.PidsExceeded = finalUsage.pids > 0
	if status, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok && status.Signaled() {
		result.Signal = status.Signal().String()
	}
	result.CPUExceeded = result.CPUExceeded || result.CPUTimeMS >= int64(cfg.CPUSeconds)*1000
	result.MemoryExceeded = result.MemoryExceeded || result.PeakResidentBytes >= uint64(cfg.MemoryMiB)<<20
	if ctx.Err() != nil {
		return result, ctx.Err()
	}
	if w.err != "" {
		return result, fmt.Errorf("Linux resource monitoring: %s", w.err)
	}
	if result.CPUExceeded {
		return result, errors.New("Linux CPU budget exceeded")
	}
	if result.MemoryExceeded {
		return result, errors.New("Linux memory budget exceeded")
	}
	if result.PidsExceeded {
		return result, errors.New("Linux thread/process budget exceeded")
	}
	if out.exceeded || stderr.exceeded {
		return result, errors.New("Linux execution output limit exceeded")
	}
	if e != nil {
		return result, e
	}
	result.Output = append([]byte(nil), out.Bytes()...)
	return result, nil
}

type processUsage struct {
	parent int
	start  uint64
	cpu    time.Duration
	rss    uint64
}

func usage(pid int, ticks uint64) (processUsage, error) {
	var r processUsage
	raw, e := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if e != nil {
		return r, e
	}
	end := strings.LastIndexByte(string(raw), ')')
	if end < 0 {
		return r, errors.New("invalid proc stat")
	}
	fields := strings.Fields(string(raw[end+1:]))
	if len(fields) < 22 {
		return r, errors.New("short proc stat")
	}
	parse := func(i int) (uint64, error) { return strconv.ParseUint(fields[i], 10, 64) }
	parent, e := parse(1)
	if e != nil {
		return r, e
	}
	r.parent = int(parent)
	user, e := parse(11)
	if e != nil {
		return r, e
	}
	system, e := parse(12)
	if e != nil {
		return r, e
	}
	r.start, e = parse(19)
	if e != nil {
		return r, e
	}
	pages, e := parse(21)
	if e != nil {
		return r, e
	}
	r.cpu = time.Duration((user + system) * uint64(time.Second) / ticks)
	r.rss = pages * uint64(os.Getpagesize())
	return r, nil
}
func clockTicks() (uint64, error) {
	b, e := os.ReadFile("/proc/self/auxv")
	if e != nil {
		return 0, e
	}
	for len(b) >= 16 {
		key := binary.LittleEndian.Uint64(b[:8])
		v := binary.LittleEndian.Uint64(b[8:16])
		if key == 17 && v > 0 && v < 100000 {
			return v, nil
		}
		b = b[16:]
	}
	return 0, errors.New("kernel clock tick rate unavailable")
}

type watchResult struct {
	cpu, memory bool
	peak        uint64
	samples     int
	err         string
}

func watch(ctx context.Context, pidfd, pid int, start, ticks uint64, cfg Config) watchResult {
	var r watchResult
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	kill := func() { _ = unix.PidfdSendSignal(pidfd, unix.SIGKILL, nil, 0) }
	for {
		select {
		case <-ctx.Done():
			return r
		case <-ticker.C:
			poll := []unix.PollFd{{Fd: int32(pidfd), Events: unix.POLLIN}}
			n, e := pollProcess(poll, 0)
			if e != nil {
				r.err = e.Error()
				kill()
				return r
			}
			if n > 0 {
				return r
			}
			u, e := usage(pid, ticks)
			if e != nil || u.start != start {
				if n, _ := pollProcess(poll, 0); n > 0 {
					return r
				}
				r.err = "bound child accounting unavailable"
				kill()
				return r
			}
			r.samples++
			if u.rss > r.peak {
				r.peak = u.rss
			}
			r.cpu = u.cpu >= time.Duration(cfg.CPUSeconds)*time.Second
			r.memory = u.rss >= uint64(cfg.MemoryMiB)<<20
			if r.cpu || r.memory {
				kill()
				return r
			}
		}
	}
}

// A runtime signal can interrupt poll without invalidating the pidfd. Retry
// EINTR only, within the original time budget and a finite attempt bound.
func pollProcess(fds []unix.PollFd, timeoutMS int) (int, error) {
	return pollInterrupted(fds, timeoutMS, unix.Poll)
}
func pollInterrupted(fds []unix.PollFd, timeoutMS int, poll func([]unix.PollFd, int) (int, error)) (int, error) {
	deadline := time.Now().Add(time.Duration(timeoutMS) * time.Millisecond)
	remaining := timeoutMS
	for attempt := 0; attempt < 128; attempt++ {
		n, err := poll(fds, remaining)
		if !errors.Is(err, unix.EINTR) {
			return n, err
		}
		if timeoutMS > 0 {
			left := time.Until(deadline)
			if left <= 0 {
				return 0, nil
			}
			remaining = int((left + time.Millisecond - 1) / time.Millisecond)
		}
	}
	return 0, unix.EINTR
}
