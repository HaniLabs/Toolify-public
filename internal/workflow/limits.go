package workflow

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"syscall"
	"time"
)

const workflowFileLimit = 128

func ExecutionResources() map[string]any {
	if runtime.GOOS == "linux" {
		return map[string]any{
			"available": nil, "runtime_probe_required": true,
			"platform_supported": runtime.GOARCH == "arm64" || runtime.GOARCH == "amd64",
			"cpu_seconds":        "0 or omitted uses timeout_seconds; otherwise 1..timeout_seconds (max 120)",
			"cpu_enforcement":    "proc sampling every 25 ms and final cgroup CPU accounting; kernel hard safety ceiling one second above the declared budget",
			"open_files":         workflowFileLimit, "core_bytes": 0, "memory_limit": true,
			"resident_memory_budget": true, "memory_mib": "0 or omitted uses 256 MiB; otherwise 32..1024 MiB",
			"memory_enforcement": "cgroup memory.max, swap disabled, pids.max=128; final kernel charged-memory peak and OOM events; supplementary proc resident samples; shared precharged pages and host-side work excluded",
			"scope":              "static saved Go through private Unix operation broker; requires WORKFLOW_LINUX_CGROUP_ROOT with delegated memory/pids controllers, non-setuid Bubblewrap, mandatory namespaces, seccomp and PID descriptors; each execution verifies setup before child release; availability is unknown until that probe",
		}
	}
	_, err := processUsage(os.Getpid())
	return map[string]any{
		"available":       runtime.GOOS == "darwin" && err == nil,
		"cpu_seconds":     "0 or omitted uses timeout_seconds; otherwise 1..timeout_seconds (max 120)",
		"cpu_enforcement": "parent libproc sampling every 25 ms plus final process accounting; overshoot depends on scheduling and parallelism",
		"open_files":      workflowFileLimit, "core_bytes": 0, "memory_limit": false, "resident_memory_budget": runtime.GOOS == "darwin" && err == nil, "memory_mib": "0 or omitted uses 256 MiB; otherwise 32..1024 MiB", "memory_enforcement": "parent libproc resident samples every 25 ms plus final peak-resident accounting; compressed/swapped memory and host-side work excluded; transient overshoot possible",
		"scope": "saved Go process only; host broker, Cua and compiler excluded; macOS service requires cgo/libproc",
	}
}

// Execution records process budgets separately from the operation broker's
// authority. CPU accounting includes trusted launch work. macOS uses sampled
// and final resident accounting; Linux additionally reports cgroup charges,
// allocation/thread limits and final group CPU usage. Host brokers are excluded.
type Execution struct {
	PidsExceeded            bool              `json:"pids_exceeded,omitempty"`
	CgroupPeakBytes         uint64            `json:"cgroup_peak_bytes,omitempty"`
	CgroupLimitsApplied     bool              `json:"cgroup_limits_applied,omitempty"`
	KernelCPUCeilingSeconds int               `json:"kernel_cpu_ceiling_seconds,omitempty"`
	ChildExited             bool              `json:"child_exited,omitempty"`
	Namespaces              map[string]uint64 `json:"namespaces,omitempty"`
	MemoryMiB               int               `json:"memory_mib,omitempty"`
	MemoryExceeded          bool              `json:"memory_exceeded,omitempty"`
	SampledResidentBytes    uint64            `json:"sampled_resident_bytes,omitempty"`
	PeakResidentBytes       uint64            `json:"peak_resident_bytes,omitempty"`
	ResourceSamples         int               `json:"resource_samples,omitempty"`
	MemoryPollMS            int               `json:"memory_poll_ms,omitempty"`
	CPUSeconds              int               `json:"cpu_seconds"`
	WallSeconds             int               `json:"wall_seconds"`
	OpenFiles               int               `json:"open_files"`
	CoreBytes               int               `json:"core_bytes"`
	LimitsApplied           bool              `json:"limits_applied"`
	UserCPUMS               int64             `json:"user_cpu_ms"`
	SystemCPUMS             int64             `json:"system_cpu_ms"`
	ExitCode                int               `json:"exit_code"`
	Signal                  string            `json:"signal,omitempty"`
	ContextError            string            `json:"context_error,omitempty"`
	CPUExceeded             bool              `json:"cpu_exceeded"`
	CPUPollMS               int               `json:"cpu_poll_ms"`
	MonitorError            string            `json:"monitor_error,omitempty"`
}

type resourceUsage struct {
	CPU           time.Duration
	ResidentBytes uint64
}

// ExecutionMemoryMiB returns the same declared budget enforced by the saved process runner.
func ExecutionMemoryMiB(s Spec) (int, error) { return memoryBudget(s) }

func memoryBudget(s Spec) (int, error) {
	if s.MemoryMiB == 0 {
		return 256, nil
	}
	if s.MemoryMiB < 32 || s.MemoryMiB > 1024 {
		return 0, errors.New("memory_mib must be 32..1024 when supplied")
	}
	return s.MemoryMiB, nil
}

func cpuBudget(s Spec) (int, error) {
	if s.TimeoutSeconds < 1 || s.TimeoutSeconds > 120 {
		return 0, errors.New("timeout must be 1..120 seconds")
	}
	if s.CPUSeconds < 0 || s.CPUSeconds > s.TimeoutSeconds {
		return 0, errors.New("cpu_seconds must be 1..timeout_seconds when supplied")
	}
	if s.CPUSeconds == 0 {
		return s.TimeoutSeconds, nil
	}
	return s.CPUSeconds, nil
}

// The script is constant. Policy and executable paths are quoted positional
// arguments, never shell source. Fail closed if setting OR reading back a hard
// or soft limit fails. Descriptor 3 is a host-owned startup receipt, closed
// before untrusted code starts; stdout/stderr remain workflow output only.
const limitedLaunch = `set -eu
ulimit -H -S -t "$1"
ulimit -H -S -n 128
ulimit -H -S -c 0
[ "$(ulimit -S -t)" = "$1" ]
[ "$(ulimit -H -t)" = "$1" ]
[ "$(ulimit -S -n)" = 128 ]
[ "$(ulimit -H -n)" = 128 ]
[ "$(ulimit -S -c)" = 0 ]
[ "$(ulimit -H -c)" = 0 ]
printf 'limits-ready\n' >&3
exec 3>&-
shift
exec /usr/bin/sandbox-exec "$@"
`

func limitedCommand(ctx context.Context, cpu int, policy, binary string) *exec.Cmd {
	return exec.CommandContext(ctx, "/bin/sh", "-c", limitedLaunch, "workflow-limits", strconv.Itoa(cpu), "-p", policy, binary)
}

func runLimited(ctx context.Context, cmd *exec.Cmd, cpu, wall, memory int) (Execution, error) {
	r := Execution{CPUSeconds: cpu, WallSeconds: wall, OpenFiles: workflowFileLimit, ExitCode: -1, CPUPollMS: 25, MemoryMiB: memory, MemoryPollMS: 25}
	if memory < 32 || memory > 1024 {
		return r, errors.New("resident memory budget unavailable or invalid")
	}
	// Probe the host API before launching. A build without the supported native
	// reader must refuse execution rather than silently rely on SIGXCPU, which
	// the Go runtime can handle without terminating on macOS.
	if _, err := processUsage(os.Getpid()); err != nil {
		return r, fmt.Errorf("workflow resource monitoring unavailable: %w", err)
	}
	reader, writer, err := os.Pipe()
	if err != nil {
		return r, err
	}
	defer reader.Close()
	cmd.ExtraFiles = []*os.File{writer}
	err = cmd.Start()
	writer.Close()
	if err != nil {
		return r, err
	}
	done := make(chan struct{})
	monitored := make(chan resourceWatch, 1)
	go func() { monitored <- watchResources(cmd.Process, cpu, memory, done) }()
	// Only the trusted launcher can write the receipt. Its exec closes this
	// descriptor; cancellation also kills it if startup does not finish.
	receipt, readErr := io.ReadAll(io.LimitReader(reader, 64))
	err = cmd.Wait()
	close(done)
	watch := <-monitored
	r.CPUExceeded = watch.cpuExceeded
	r.MemoryExceeded = watch.memoryExceeded
	r.SampledResidentBytes = watch.peakResident
	r.ResourceSamples = watch.samples
	r.MonitorError = watch.err
	r.LimitsApplied = readErr == nil && string(receipt) == "limits-ready\n"
	r.recordProcessState(cmd.ProcessState)
	if ctx.Err() != nil {
		r.ContextError = ctx.Err().Error()
	}
	if !r.LimitsApplied {
		return r, fmt.Errorf("workflow resource limit setup failed (process error: %v)", err)
	}
	if r.MonitorError != "" {
		return r, fmt.Errorf("workflow resource monitoring failed: %s", r.MonitorError)
	}
	if r.MemoryExceeded {
		return r, errors.New("workflow resident memory budget exceeded")
	}
	if r.CPUExceeded {
		return r, errors.New("workflow CPU budget exceeded")
	}
	return r, err
}

type resourceWatch struct {
	cpuExceeded    bool
	memoryExceeded bool
	peakResident   uint64
	samples        int
	err            string
}

func watchResources(process *os.Process, seconds, memory int, done <-chan struct{}) resourceWatch {
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	result := resourceWatch{}
	for {
		select {
		case <-done:
			return result
		case <-ticker.C:
			used, err := processUsage(process.Pid)
			if errors.Is(err, os.ErrProcessDone) {
				return result
			}
			if err != nil {
				if errors.Is(process.Kill(), os.ErrProcessDone) {
					return result
				}
				result.err = err.Error()
				return result
			}
			// The numeric PID could have been reaped while libproc was reading.
			// os.Process coordinates Signal with Wait; do not attach a sample
			// from a potentially recycled PID to this execution report.
			if err := process.Signal(syscall.Signal(0)); err != nil {
				if errors.Is(err, os.ErrProcessDone) {
					return result
				}
				_ = process.Kill()
				result.err = err.Error()
				return result
			}
			previous := result
			result.samples++
			if used.ResidentBytes > result.peakResident {
				result.peakResident = used.ResidentBytes
			}
			result.cpuExceeded = used.CPU >= time.Duration(seconds)*time.Second
			result.memoryExceeded = used.ResidentBytes >= uint64(memory)<<20
			if result.cpuExceeded || result.memoryExceeded {
				// os.Process.Kill coordinates with Wait and will not signal a recycled PID.
				if err := process.Kill(); err != nil {
					if errors.Is(err, os.ErrProcessDone) {
						return previous
					}
					result.err = err.Error()
				}
				return result
			}
		}
	}
}

func (r *Execution) recordProcessState(state *os.ProcessState) {
	if state != nil {
		r.UserCPUMS = state.UserTime().Milliseconds()
		r.SystemCPUMS = state.SystemTime().Milliseconds()
		r.ExitCode = state.ExitCode()
		r.Signal = processSignal(state)
		peak, peakErr := processPeakResident(state)
		r.PeakResidentBytes = peak
		if peakErr != nil && r.MonitorError == "" {
			r.MonitorError = peakErr.Error()
		}
		r.MemoryExceeded = r.MemoryExceeded || peak >= uint64(r.MemoryMiB)<<20
		// A short process can cross its budget and exit between samples. Its
		// kernel exit accounting is still authoritative for accepting output.
		r.CPUExceeded = r.CPUExceeded || state.UserTime()+state.SystemTime() >= time.Duration(r.CPUSeconds)*time.Second
	}
}
