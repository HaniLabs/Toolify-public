package service

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/storage"
)

func TestExclusiveStateOwnershipAndClose(t *testing.T) {
	root := t.TempDir()
	s, e := New(root, "go", "cua")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = New(root, "go", "cua"); e == nil {
		t.Fatal("second writer admitted")
	}
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Call(context.Background(), "owner", "capabilities", nil); e == nil {
		t.Fatal("closed service accepted work")
	}
	s2, e := New(root, "go", "cua")
	if e != nil {
		t.Fatal("lock not released", e)
	}
	defer s2.Close()
}
func TestOSLockReleasedOnProcessDeath(t *testing.T) {
	if os.Getenv("WORKFLOW_LOCK_CHILD") == "1" {
		s, e := New(os.Getenv("WORKFLOW_LOCK_ROOT"), "go", "cua")
		if e != nil {
			os.Exit(2)
		}
		_ = s
		os.WriteFile(filepath.Join(os.Getenv("WORKFLOW_LOCK_ROOT"), "ready"), []byte("yes"), 0600)
		select {}
	}
	root := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^TestOSLockReleasedOnProcessDeath$")
	cmd.Env = append(os.Environ(), "WORKFLOW_LOCK_CHILD=1", "WORKFLOW_LOCK_ROOT="+root)
	if e := cmd.Start(); e != nil {
		t.Fatal(e)
	}
	defer cmd.Process.Kill()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, e := os.Stat(filepath.Join(root, "ready")); e == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("child never locked state")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, e := New(root, "go", "cua"); e == nil {
		t.Fatal("cross-process writer admitted")
	}
	cmd.Process.Kill()
	cmd.Wait()
	s, e := New(root, "go", "cua")
	if e != nil {
		t.Fatal("OS did not release lock", e)
	}
	defer s.Close()
}
func TestRestartMarksCaptureAndJobInterrupted(t *testing.T) {
	root := t.TempDir()
	state := State{Environments: map[string]Environment{}, Accounts: map[string]Account{}, Jobs: map[string]Job{"job": {ID: "job", State: "running"}}, Captures: map[string]CaptureRecord{"run": {RunID: "run", AccountID: "a", EnvironmentID: "env", State: "running", Started: time.Now()}}}
	if e := storage.WriteJSON(filepath.Join(root, "state.json"), state); e != nil {
		t.Fatal(e)
	}
	s, e := New(root, "go", "cua")
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	if s.state.Captures["run"].State != "interrupted" || s.state.Jobs["job"].State != "failed" {
		t.Fatal("crash looked successful")
	}
	rows := evidenceRowsTest(t, s.Evidence, "a", evidence.Query{RunID: "run", Kind: "capture.coverage"})
	if len(rows) != 1 || rows[0].Data["state"] != "interrupted" {
		t.Fatal("missing honest coverage terminal marker")
	}
}
func TestCloseWaitsForActiveCalls(t *testing.T) {
	s, _ := New(t.TempDir(), "go", "cua")
	if e := s.begin(); e != nil {
		t.Fatal(e)
	}
	closed := make(chan struct{})
	go func() { s.Close(); close(closed) }()
	select {
	case <-closed:
		t.Fatal("closed before call ended")
	case <-time.After(20 * time.Millisecond):
	}
	s.calls.Done()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("close did not finish")
	}
}
