// Package linuxsandbox supplies the Linux execution boundary for saved static Go
// programs. The workflow manager supplies operation authority; this package
// grants only its private Unix broker socket, never host TCP or arbitrary files.
package linuxsandbox

import (
	"context"
	"time"
)

type Config struct {
	CgroupRoot   string
	Program      string
	Arguments    []string
	Environment  []string
	BrokerSocket string
	Input        []byte
	CPUSeconds   int
	MemoryMiB    int
	Wall         time.Duration
}

type Result struct {
	PidsExceeded            bool              `json:"pids_exceeded"`
	CgroupPeakBytes         uint64            `json:"cgroup_peak_bytes"`
	CgroupLimitsApplied     bool              `json:"cgroup_limits_applied"`
	KernelCPUCeilingSeconds int               `json:"kernel_cpu_ceiling_seconds"`
	Output                  []byte            `json:"output,omitempty"`
	Stderr                  string            `json:"stderr,omitempty"`
	ChildExited             bool              `json:"child_exited"`
	ChildPID                int               `json:"child_pid"`
	LimitsApplied           bool              `json:"limits_applied"`
	Namespaces              map[string]uint64 `json:"namespaces,omitempty"`
	ExitCode                int               `json:"exit_code"`
	CPUExceeded             bool              `json:"cpu_exceeded"`
	MemoryExceeded          bool              `json:"memory_exceeded"`
	PeakResidentBytes       uint64            `json:"peak_resident_bytes"`
	SampledResidentBytes    uint64            `json:"sampled_resident_bytes,omitempty"`
	UserCPUMS               int64             `json:"user_cpu_ms"`
	SystemCPUMS             int64             `json:"system_cpu_ms"`
	Signal                  string            `json:"signal,omitempty"`
	CPUTimeMS               int64             `json:"cpu_time_ms"`
	Samples                 int               `json:"samples"`
	MonitorError            string            `json:"monitor_error,omitempty"`
}

// Run refuses unsupported hosts; no fallback executes the program unsandboxed.
func Run(ctx context.Context, cfg Config) (Result, error) { return run(ctx, cfg) }
