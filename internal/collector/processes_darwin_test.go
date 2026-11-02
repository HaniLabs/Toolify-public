//go:build darwin

package collector

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

func TestProcessInventoryFailureSignalsAndDrains(t *testing.T) {
	root := exec.Command("/bin/sleep", "60")
	if err := root.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Process.Kill(); _ = root.Wait() }()
	rows, err := unix.SysctlKinfoProcSlice("kern.proc.pid", root.Process.Pid)
	if err != nil || len(rows) != 1 {
		t.Fatal(err)
	}
	p := rows[0].Proc
	store, err := evidence.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	c := ProcessTree{Scope: Scope{RunID: "run", AccountID: "a", EnvironmentID: "env", ProcessID: root.Process.Pid}, Identity: fmt.Sprintf("%d:%d:%d", p.P_pid, p.P_starttime.Sec, p.P_starttime.Usec), Store: store}
	if err = c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer c.Stop()
	if err = root.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = root.Wait()
	select {
	case <-c.Done():
	case <-time.After(4 * time.Second):
		t.Fatal("collector failure did not signal")
	}
	coverage, err := c.Stop()
	if err == nil || c.Err() == nil || coverage.Modules[ProcessModule] != "failed" || coverage.Missing["inventory_failed"] != 1 {
		t.Fatal(coverage, err)
	}
}

func TestKernelProcessCollectorScopeAndDrain(t *testing.T) {
	// The root is a real child shell. Its helper is in scope; this test process
	// and the independent sibling are deliberately outside that root's tree.
	root := exec.Command("/bin/sh", "-c", "sleep 60 & wait")
	if err := root.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Process.Kill(); _ = root.Wait() }()
	sibling := exec.Command("/bin/sleep", "60")
	if err := sibling.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sibling.Process.Kill(); _ = sibling.Wait() }()
	info, err := unix.SysctlKinfoProcSlice("kern.proc.pid", root.Process.Pid)
	if err != nil || len(info) != 1 {
		t.Fatal(info, err)
	}
	p := info[0].Proc
	identity := fmt.Sprintf("%d:%d:%d", p.P_pid, p.P_starttime.Sec, p.P_starttime.Usec)
	store, err := evidence.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	c := ProcessTree{Scope: Scope{RunID: "run", AccountID: "a", EnvironmentID: "env", ProcessID: root.Process.Pid}, Identity: identity, Store: store}
	if err = c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer c.Stop()
	deadline := time.Now().Add(4 * time.Second)
	helper := 0
	for time.Now().Before(deadline) {
		for _, row := range evidenceRows(t, store, "a", evidence.Query{RunID: "run"}) {
			if row.ProcessID == sibling.Process.Pid || row.ProcessID == os.Getpid() {
				t.Fatal("unrelated process admitted", row)
			}
			if row.ProcessID != root.Process.Pid {
				helper = row.ProcessID
			}
		}
		if helper != 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if helper == 0 {
		t.Fatal("real helper missing")
	}
	defer func() {
		if p, e := os.FindProcess(helper); e == nil {
			_ = p.Kill()
		}
	}()
	coverage, err := c.Stop()
	if err != nil || coverage.Events < 2 || coverage.Modules[ProcessModule] != "enabled" {
		t.Fatal(coverage, err)
	}
	before := coverage.Events
	time.Sleep(1100 * time.Millisecond)
	after, _ := c.Stop()
	if after.Events != before {
		t.Fatal("collector continued after drain")
	}
	if _, err = processInventory(root.Process.Pid, "wrong"); err == nil {
		t.Fatal("wrong kernel identity accepted")
	}
}
