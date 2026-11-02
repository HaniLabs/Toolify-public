//go:build linux && (arm64 || amd64)

package linuxsandbox

import (
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type executionGroup struct {
	path string
	fd   int
}
type groupUsage struct{ peak, user, system, total, oom, pids uint64 }

func newExecutionGroup(root string, memory int) (*executionGroup, error) {
	if !filepath.IsAbs(root) {
		return nil, errors.New("delegated cgroup v2 root required")
	}
	root, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, err
	}
	var fs unix.Statfs_t
	if err = unix.Statfs(root, &fs); err != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC {
		return nil, errors.New("execution root must be cgroup v2")
	}
	controllers, err := os.ReadFile(filepath.Join(root, "cgroup.subtree_control"))
	if err != nil {
		return nil, err
	}
	values := " " + strings.TrimSpace(string(controllers)) + " "
	if !strings.Contains(values, " memory ") || !strings.Contains(values, " pids ") {
		return nil, errors.New("delegated memory and pids controllers required")
	}
	path, err := os.MkdirTemp(root, "workflow-")
	if err != nil {
		return nil, err
	}
	g := &executionGroup{path: path, fd: -1}
	ready := false
	defer func() {
		if !ready {
			_ = g.close()
		}
	}()
	for name, value := range map[string]string{"memory.max": strconv.FormatUint(uint64(memory)<<20, 10), "memory.swap.max": "0", "memory.oom.group": "1", "pids.max": "128"} {
		if err = os.WriteFile(filepath.Join(path, name), []byte(value), 0600); err != nil {
			return nil, err
		}
		raw, e := os.ReadFile(filepath.Join(path, name))
		if e != nil || strings.TrimSpace(string(raw)) != value {
			return nil, fmt.Errorf("cgroup %s readback failed", name)
		}
	}
	if _, err = g.usage(); err != nil {
		return nil, err
	}
	g.fd, err = unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	ready = true
	return g, nil
}
func groupFields(path string) (map[string]uint64, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	values := map[string]uint64{}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			return nil, errors.New("invalid cgroup accounting")
		}
		value, e := strconv.ParseUint(fields[1], 10, 64)
		if e != nil {
			return nil, e
		}
		values[fields[0]] = value
	}
	return values, nil
}
func (g *executionGroup) usage() (groupUsage, error) {
	var result groupUsage
	raw, err := os.ReadFile(filepath.Join(g.path, "memory.peak"))
	if err != nil {
		return result, err
	}
	result.peak, err = strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil {
		return result, err
	}
	cpu, err := groupFields(filepath.Join(g.path, "cpu.stat"))
	if err != nil {
		return result, err
	}
	for _, key := range []string{"usage_usec", "user_usec", "system_usec"} {
		if _, ok := cpu[key]; !ok {
			return result, errors.New("cgroup CPU accounting missing")
		}
	}
	result.total, result.user, result.system = cpu["usage_usec"], cpu["user_usec"], cpu["system_usec"]
	events, err := groupFields(filepath.Join(g.path, "memory.events"))
	if err != nil {
		return result, err
	}
	if _, ok := events["oom_kill"]; !ok {
		return result, errors.New("cgroup OOM accounting missing")
	}
	result.oom = events["oom"] + events["oom_kill"]
	pids, err := groupFields(filepath.Join(g.path, "pids.events"))
	if err != nil {
		return result, err
	}
	value, ok := pids["max"]
	if !ok {
		return result, errors.New("cgroup process accounting missing")
	}
	result.pids = value
	return result, nil
}
func (g *executionGroup) close() error {
	if g.fd >= 0 {
		unix.Close(g.fd)
		g.fd = -1
	}
	// Only this freshly created execution group is affected. No host PID signals.
	deadline := time.Now().Add(2 * time.Second)
	for {
		fields, err := groupFields(filepath.Join(g.path, "cgroup.events"))
		if err != nil {
			return err
		}
		populated, ok := fields["populated"]
		if !ok {
			return errors.New("cgroup closure accounting missing")
		}
		if populated == 0 {
			return os.Remove(g.path)
		}
		if err = os.WriteFile(filepath.Join(g.path, "cgroup.kill"), []byte("1"), 0600); err != nil {
			return err
		}
		if time.Now().After(deadline) {
			return errors.New("execution cgroup remains populated")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
