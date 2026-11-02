//go:build !darwin

package workflow

import (
	"errors"
	"os"
)

// The Linux runner records its own accounting; other hosts refuse execution.
func processSignal(*os.ProcessState) string { return "" }

func processPeakResident(*os.ProcessState) (uint64, error) {
	return 0, errors.New("final resident memory accounting unavailable")
}
