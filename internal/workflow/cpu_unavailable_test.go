//go:build !darwin || !cgo

package workflow

import (
	"context"
	"os/exec"
	"runtime"
	"strings"
	"testing"
)

func TestUnavailableCPUMonitorRefusesLaunch(t *testing.T) {
	if runtime.GOOS != "linux" && ExecutionResources()["available"] != false {
		t.Fatal("unsupported monitor advertised")
	}
	cmd := exec.Command("/must-not-launch")
	r, err := runLimited(context.Background(), cmd, 1, 2, 256)
	if err == nil || !strings.Contains(err.Error(), "resource monitoring unavailable") || cmd.Process != nil || r.LimitsApplied {
		t.Fatal(r, err)
	}
}
