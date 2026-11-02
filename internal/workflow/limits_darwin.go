package workflow

import (
	"errors"
	"os"
	"syscall"
)

func processSignal(state *os.ProcessState) string {
	if status, ok := state.Sys().(syscall.WaitStatus); ok && status.Signaled() {
		return status.Signal().String()
	}
	return ""
}

// Darwin wait4/getrusage reports the peak resident set in bytes.
func processPeakResident(state *os.ProcessState) (uint64, error) {
	usage, ok := state.SysUsage().(*syscall.Rusage)
	if !ok || usage.Maxrss <= 0 {
		return 0, errors.New("final resident memory accounting unavailable")
	}
	return uint64(usage.Maxrss), nil
}
