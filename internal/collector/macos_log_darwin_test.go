//go:build darwin && cgo

package collector

import (
	"context"
	"fmt"
	"golang.org/x/sys/unix"
	"os/exec"
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

func TestMacLogRealProcessExitStopsCollectorAndRejectsFurtherSamples(t *testing.T) {
	cmd := exec.Command("/bin/sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	info, err := unix.SysctlKinfoProcSlice("kern.proc.pid", cmd.Process.Pid)
	if err != nil || len(info) != 1 {
		t.Fatal(info, err)
	}
	p := info[0].Proc
	store, err := evidence.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	c := &MacLog{Scope: Scope{RunID: "run", AccountID: "account", ProcessID: cmd.Process.Pid}, Identity: fmt.Sprintf("%d:%d:%d", p.P_pid, p.P_starttime.Sec, p.P_starttime.Usec), Store: store, read: func(int, time.Time, time.Time) ([]byte, error) { return []byte(`{"rows":[]}`), nil }}
	if err = c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer c.Stop()
	if err = cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	select {
	case <-c.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("collector ignored process exit")
	}
	cov, err := c.Stop()
	if err == nil || cov.Modules[MacLogModule] != "failed" || cov.Missing["snapshot_failed"] != 1 {
		t.Fatal(cov, err)
	}
	again, _ := c.Stop()
	if again.Events != cov.Events || !again.Stopped.Equal(cov.Stopped) {
		t.Fatal("non-idempotent stop")
	}
}
