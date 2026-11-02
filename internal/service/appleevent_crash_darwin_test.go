//go:build darwin && cgo

package service

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/appleevents"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/storage"
)

// Keep the shared daemon untouched: close the real owned Cua session before
// pausing at the worker checkpoint boundary. This isolates worker-journal crash
// recovery from the separately tested unresolved daemon-session crash boundary.
func TestAppleWorkerCrashChild(t *testing.T) {
	phase := os.Getenv("WORKFLOW_APPLE_CRASH_CHILD")
	if phase == "" {
		t.Skip("child only")
	}
	root, state := os.Getenv("WORKFLOW_APPLE_CRASH_ROOT"), os.Getenv("WORKFLOW_APPLE_CRASH_STATE")
	s, e := New(state, filepath.Join(root, "work/tools/go/bin/go"), filepath.Join(root, "work/venv/bin/cua-driver"))
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	cache, _ := os.UserCacheDir()
	s.NativeSocket = filepath.Join(cache, "cua-driver/cua-driver.sock")
	s.appleWorkerBinary = filepath.Join(root, "work/workflow-appleevent-product")
	s.appleWorkerBoundary = func(run, boundary string) {
		if boundary != phase {
			return
		}
		if e := s.captures[run].MacOS.Close(); e != nil {
			t.Fatal(e)
		}
		if e := storage.WriteJSON(filepath.Join(state, "boundary.json"), map[string]string{"run_id": run, "phase": phase}); e != nil {
			t.Fatal(e)
		}
		for {
			time.Sleep(time.Second)
		}
	}
	call := func(op string, args map[string]any) any {
		v, e := s.Call(context.Background(), "owner", op, args)
		if e != nil {
			t.Fatal(op, e)
		}
		return v
	}
	env := appleEnv()
	env.MacOS.BundleID = "org.workflow.NativeAppleEventFixture"
	env.MacOS.WindowTitle = "Workflow Native Catalog"
	raw, _ := json.Marshal(env)
	var config map[string]any
	json.Unmarshal(raw, &config)
	call("environment.put", config)
	call("account.put", map[string]any{"id": "native", "environment_id": "env"})
	started := call("capture.start", map[string]any{"account_id": "native"}).(map[string]any)
	run := started["run_id"].(string)
	call("macos.api.call", map[string]any{"account_id": "native", "run_id": run, "input": map[string]any{"query": "blue"}})
	t.Fatal("fault boundary not reached")
}
func TestAppleWorkerRealJournalCrashRecovery(t *testing.T) {
	if os.Getenv("WORKFLOW_TEST_APPLE_CRASH") != "1" {
		t.Skip("explicit real Cua/Apple Event crash test")
	}
	root, e := filepath.Abs("../..")
	if e != nil {
		t.Fatal(e)
	}
	base, e := os.MkdirTemp(filepath.Join(root, "work"), "apple-worker-crash-")
	if e != nil {
		t.Fatal(e)
	}
	report := map[string]any{"timestamp": time.Now().UTC(), "state_directory": base, "cua_session_closed_before_crash": true, "no_operation_replayed": true, "passed": false}
	cases := []map[string]any{}
	defer func() {
		report["cases"] = cases
		storage.WriteJSON(filepath.Join(root, "outputs/macos-appleevent-crash-checks.json"), report)
	}()
	for _, phase := range []string{"started", "returned"} {
		state := filepath.Join(base, phase)
		os.MkdirAll(state, 0700)
		log, e := os.Create(filepath.Join(state, "child.log"))
		if e != nil {
			t.Fatal(e)
		}
		cmd := exec.Command(os.Args[0], "-test.run=^TestAppleWorkerCrashChild$", "-test.v")
		cmd.Env = append(os.Environ(), "WORKFLOW_APPLE_CRASH_CHILD="+phase, "WORKFLOW_APPLE_CRASH_ROOT="+root, "WORKFLOW_APPLE_CRASH_STATE="+state)
		cmd.Stdout = log
		cmd.Stderr = log
		if e = cmd.Start(); e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait(); _ = log.Close() })
		var boundary map[string]string
		deadline := time.Now().Add(40 * time.Second)
		for time.Now().Before(deadline) {
			raw, e := os.ReadFile(filepath.Join(state, "boundary.json"))
			if e == nil && json.Unmarshal(raw, &boundary) == nil {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if boundary["run_id"] == "" {
			cmd.Process.Kill()
			cmd.Wait()
			log.Close()
			t.Fatal("boundary unavailable; inspect", state)
		}
		raw, e := os.ReadFile(filepath.Join(state, "state.json"))
		if e != nil {
			t.Fatal(e)
		}
		var persisted State
		if json.Unmarshal(raw, &persisted) != nil {
			t.Fatal("invalid persisted state")
		}
		run := boundary["run_id"]
		worker := persisted.Captures[run].AppleWorker
		checkpoint := persisted.MacCheckpoints[run]
		if worker == nil || worker.Closed || checkpoint.Phase != "closed" {
			t.Fatal("wrong committed worker/Cua boundary", worker, checkpoint)
		}
		identity, live, e := appleevents.WorkerIdentity(worker.PID)
		if e != nil || phase == "started" && (!live || identity != worker.Identity) || phase == "returned" && live {
			t.Fatal("unexpected worker lifecycle", phase, identity, live, e)
		}
		if e = cmd.Process.Kill(); e != nil {
			t.Fatal(e)
		}
		cmd.Wait()
		log.Close()
		deadline = time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if verifyAppleWorkerClosed(worker) == nil {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if e = verifyAppleWorkerClosed(worker); e != nil {
			t.Fatal(e)
		}
		s, e := New(state, filepath.Join(root, "work/tools/go/bin/go"), filepath.Join(root, "work/venv/bin/cua-driver"))
		if e != nil {
			t.Fatal(e)
		}
		cache, _ := os.UserCacheDir()
		s.NativeSocket = filepath.Join(cache, "cua-driver/cua-driver.sock")
		record := s.state.Captures[run]
		if record.State != "interrupted" || !record.cleanupUnresolved() {
			s.Close()
			t.Fatal("restart lost pending worker fence", record)
		}
		if _, e = s.Call(context.Background(), "owner", "capture.start", map[string]any{"account_id": "native"}); e == nil {
			s.Close()
			t.Fatal("unverified worker capture admitted")
		}
		v, e := s.Call(context.Background(), "owner", "capture.verify_cleanup", map[string]any{"account_id": "native", "run_id": run})
		if e != nil {
			s.Close()
			t.Fatal(e)
		}
		verified := v.(CaptureRecord)
		if verified.cleanupUnresolved() || verified.AppleWorker == nil || !verified.AppleWorker.Closed || verified.State != "interrupted" {
			s.Close()
			t.Fatal("bad verified cleanup", verified)
		}
		current, daemonLive, e := checkpointProcess(checkpoint.Ownership.Daemon.PID)
		if e != nil || !daemonLive || current != checkpoint.Ownership.Daemon {
			s.Close()
			t.Fatal("shared daemon changed", current, e)
		}
		s.Close()
		cases = append(cases, map[string]any{"phase": phase, "run_id": run, "worker": worker, "interrupted_capture_preserved": true, "worker_exit_observed": true, "cleanup_verified": true, "shared_daemon_unchanged": true})
	}
	report["passed"] = true
}
