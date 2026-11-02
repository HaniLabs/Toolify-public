//go:build darwin && cgo

package workflow

/*
#include <libproc.h>
#include <sys/resource.h>
#include <errno.h>
#include <mach/mach_time.h>

static int workflow_process_usage(int pid, uint64_t *user, uint64_t *system, uint64_t *resident) {
    struct rusage_info_v0 usage = {0};
    mach_timebase_info_data_t scale;
    if (mach_timebase_info(&scale) != KERN_SUCCESS || scale.denom == 0) {
        return ENOTSUP;
    }
    if (proc_pid_rusage(pid, RUSAGE_INFO_V0, (rusage_info_t *)&usage) != 0) {
        return errno;
    }
    __uint128_t u = (__uint128_t)usage.ri_user_time * scale.numer / scale.denom;
    __uint128_t s = (__uint128_t)usage.ri_system_time * scale.numer / scale.denom;
    // Saturation fails toward budget exhaustion even for implausibly large
    // counters, rather than wrapping a signed Go duration.
    *user = u > INT64_MAX / 2 ? INT64_MAX / 2 : (uint64_t)u;
    *system = s > INT64_MAX / 2 ? INT64_MAX / 2 : (uint64_t)s;
    *resident = usage.ri_resident_size;
    return 0;
}
*/
import "C"

import (
	"os"
	"syscall"
	"time"
)

// libproc reports cumulative user/system Mach absolute time across the process's
// threads. Convert using the host timebase (not 1:1 on Apple Silicon). This
// observer executes in the trusted service, outside Seatbelt.
func processUsage(pid int) (resourceUsage, error) {
	var user, system, resident C.uint64_t
	if code := C.workflow_process_usage(C.int(pid), &user, &system, &resident); code != 0 {
		if syscall.Errno(code) == syscall.ESRCH {
			return resourceUsage{}, os.ErrProcessDone
		}
		return resourceUsage{}, syscall.Errno(code)
	}
	return resourceUsage{CPU: time.Duration(user) + time.Duration(system), ResidentBytes: uint64(resident)}, nil
}
