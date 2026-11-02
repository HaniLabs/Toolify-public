package workflow

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/linuxsandbox"
)

func executeSaved(ctx context.Context, binary, dir string, networkOrigins, environment []string, input []byte, socket string, cpu, wall, memory int) (Execution, []byte, string, error) {
	if runtime.GOOS == "linux" {
		result, err := linuxsandbox.Run(ctx, linuxsandbox.Config{CgroupRoot: os.Getenv("WORKFLOW_LINUX_CGROUP_ROOT"), Program: binary, Environment: environment, BrokerSocket: socket, Input: input, CPUSeconds: cpu, Wall: time.Duration(wall) * time.Second, MemoryMiB: memory})
		execution := Execution{PidsExceeded: result.PidsExceeded, CgroupLimitsApplied: result.CgroupLimitsApplied, CgroupPeakBytes: result.CgroupPeakBytes, KernelCPUCeilingSeconds: result.KernelCPUCeilingSeconds, CPUSeconds: cpu, WallSeconds: wall, MemoryMiB: memory, OpenFiles: workflowFileLimit, LimitsApplied: result.LimitsApplied, UserCPUMS: result.UserCPUMS, SystemCPUMS: result.SystemCPUMS, ExitCode: result.ExitCode, Signal: result.Signal, CPUExceeded: result.CPUExceeded, MemoryExceeded: result.MemoryExceeded, SampledResidentBytes: result.SampledResidentBytes, PeakResidentBytes: result.PeakResidentBytes, ResourceSamples: result.Samples, CPUPollMS: 25, MemoryPollMS: 25, MonitorError: result.MonitorError, ChildExited: result.ChildExited, Namespaces: result.Namespaces}
		if errors.Is(err, context.Canceled) {
			execution.ContextError = context.Canceled.Error()
		}
		if errors.Is(err, context.DeadlineExceeded) {
			execution.ContextError = context.DeadlineExceeded.Error()
		}
		return execution, result.Output, result.Stderr, err
	}
	// Seatbelt supports localhost:port rules. Broker mode admits only its port;
	// legacy direct mode admits controlled loopback fixture ports.
	var networkRules strings.Builder
	for _, origin := range networkOrigins {
		u, _ := url.Parse(origin)
		if u.Hostname() != "127.0.0.1" {
			return Execution{}, nil, "", errors.New("sandbox currently supports controlled IPv4 loopback origins only")
		}
		port := u.Port()
		if port == "" {
			if u.Scheme == "https" {
				port = "443"
			} else {
				port = "80"
			}
		}
		if _, e := strconv.ParseUint(port, 10, 16); e != nil {
			return Execution{}, nil, "", e
		}
		fmt.Fprintf(&networkRules, "(allow network-outbound (remote ip \"localhost:%s\"))\n", port)
	}
	policy := fmt.Sprintf(`(version 1)
(deny default)
(allow process-exec (literal %s))
(allow sysctl-read)
(allow mach-lookup (global-name "com.apple.system.logger"))
(allow file-read* (literal "/") (literal %s) (subpath "/System/Library") (subpath "/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld") (subpath "/usr/lib") (literal "/dev/urandom") (literal "/dev/null") (literal "/etc/localtime") (subpath "/private/var/db/timezone"))
%s`, strconv.Quote(binary), strconv.Quote(binary), networkRules.String())
	cmd := limitedCommand(ctx, cpu, policy, binary)
	cmd.Dir = dir
	cmd.Env = append([]string{"LANG=C", "TZ=UTC"}, environment...)

	cmd.Stdin = bytes.NewReader(input)
	out := &limitedBuffer{Max: 1 << 20}
	stderr := &limitedBuffer{Max: 8192}
	cmd.Stdout, cmd.Stderr = out, stderr
	execution, err := runLimited(ctx, cmd, cpu, wall, memory)
	return execution, out.Bytes(), stderr.String(), err
}
