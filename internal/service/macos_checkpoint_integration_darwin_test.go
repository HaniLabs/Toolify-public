//go:build darwin

package service

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/cua"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/storage"
)

// This child uses the production Service.Call path and real Cua. The only
// injected behavior pauses after a successfully persisted lifecycle boundary,
// allowing the parent to kill the coordinator at a deterministic crash point.
func TestMacCheckpointCrashChild(t *testing.T) {
	phase := os.Getenv("WORKFLOW_MAC_CHECKPOINT_CHILD")
	if phase == "" {
		t.Skip("child process only")
	}
	root, state := os.Getenv("WORKFLOW_MAC_CHECKPOINT_ROOT"), os.Getenv("WORKFLOW_MAC_CHECKPOINT_STATE")
	s, err := New(state, filepath.Join(root, "work/tools/go/bin/go"), filepath.Join(root, "work/venv/bin/cua-driver"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cache, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	s.NativeSocket = filepath.Join(cache, "cua-driver/cua-driver.sock")
	s.nativeCheckpointBoundary = func(run, boundary string) {
		if boundary != phase {
			return
		}
		if err := storage.WriteJSON(filepath.Join(state, "boundary.json"), map[string]string{"run_id": run, "phase": phase}); err != nil {
			t.Fatal(err)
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
	call("environment.put", map[string]any{"id": "env", "kind": "macos-native", "macos": map[string]any{"bundle_id": "org.workflow.NativeFixture", "window_title": "Workflow Native Catalog"}})
	call("account.put", map[string]any{"id": "native", "environment_id": "env"})
	start := call("capture.start", map[string]any{"account_id": "native"}).(map[string]any)
	run := start["run_id"].(string)
	call("capture.action", map[string]any{"account_id": "native", "run_id": run, "tool": "desktop_snapshot", "arguments": map[string]any{}})
	call("capture.stop", map[string]any{"account_id": "native", "run_id": run})
	t.Fatal("requested boundary was not reached")
}

func checkpointProcess(pid int) (cua.OwnedProcess, bool, error) {
	rows, err := unix.SysctlKinfoProcSlice("kern.proc.pid", pid)
	if err != nil {
		return cua.OwnedProcess{}, false, err
	}
	if len(rows) == 0 {
		return cua.OwnedProcess{}, false, nil
	}
	if len(rows) != 1 || int(rows[0].Eproc.Ucred.Uid) != os.Getuid() {
		return cua.OwnedProcess{}, false, fmt.Errorf("process identity unavailable")
	}
	p := rows[0].Proc
	if p.P_stat == 5 {
		return cua.OwnedProcess{}, false, nil
	}
	return cua.OwnedProcess{PID: pid, Identity: fmt.Sprintf("%d:%d:%d", pid, p.P_starttime.Sec, p.P_starttime.Usec)}, true, nil
}

func TestMacCheckpointRealCrashRecovery(t *testing.T) {
	if os.Getenv("WORKFLOW_TEST_MAC_CHECKPOINTS") != "1" {
		t.Skip("explicit real macOS fixture verification only")
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	stateRoot, err := os.MkdirTemp(filepath.Join(root, "work"), "mac-checkpoint-real-")
	if err != nil {
		t.Fatal(err)
	}
	cases := []map[string]any{}
	report := map[string]any{"timestamp": time.Now().UTC(), "state_directory": stateRoot, "controlled_fixture": true, "real_cua": true, "coordinator": "production Service.Call in a subprocess test binary; deterministic pause after committed storage boundary", "cases": cases, "all_checks_passed": false}
	defer func() {
		report["cases"] = cases
		storage.WriteJSON(filepath.Join(root, "outputs/macos-checkpoint-checks.json"), report)
	}()
	cache, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	fence := filepath.Join(cache, "workflow-program/native-desktop.pending.json")
	if _, e := os.Lstat(fence); !os.IsNotExist(e) {
		t.Fatal("pre-existing native fence; never remove another capture's record")
	}
	baseline, err := cua.StartNative(context.Background(), filepath.Join(root, "work/venv/bin/cua-driver"), filepath.Join(cache, "cua-driver/cua-driver.sock"), "workflow-native-"+strconv.FormatInt(time.Now().UnixNano(), 16)+"abcd", cua.NativeTarget{BundleID: "org.workflow.NativeFixture", WindowTitle: "Workflow Native Catalog"}, func(o cua.NativeOwnership) error {
		return storage.WriteJSON(filepath.Join(stateRoot, "baseline-ownership.json"), o)
	})
	if err != nil {
		t.Fatal(err)
	}
	observed, _, err := baseline.Observe(context.Background())
	if err != nil {
		baseline.Close()
		t.Fatal(err)
	}
	values := func(nodes []cua.NativeNode) map[string]any {
		v := map[string]any{}
		for _, n := range nodes {
			if n.Label == "Search products" || n.Label == "Result" {
				v[n.Label] = n.Value
			}
		}
		return v
	}
	expected := values(observed.Nodes)
	if len(expected) != 2 {
		baseline.Close()
		t.Fatal("fixture controls unavailable")
	}
	if err = baseline.Close(); err != nil {
		t.Fatal(err)
	}
	for _, phase := range []string{"prepared", "closed", "fence-cleared"} {
		state := filepath.Join(stateRoot, phase)
		if err = os.MkdirAll(state, 0700); err != nil {
			t.Fatal(err)
		}
		log, e := os.Create(filepath.Join(state, "child.log"))
		if e != nil {
			t.Fatal(e)
		}
		cmd := exec.Command(os.Args[0], "-test.run=^TestMacCheckpointCrashChild$", "-test.v")
		cmd.Env = append(os.Environ(), "WORKFLOW_MAC_CHECKPOINT_CHILD="+phase, "WORKFLOW_MAC_CHECKPOINT_ROOT="+root, "WORKFLOW_MAC_CHECKPOINT_STATE="+state)
		cmd.Stdout = log
		cmd.Stderr = log
		if err = cmd.Start(); err != nil {
			t.Fatal(err)
		}
		var boundary map[string]string
		deadline := time.Now().Add(45 * time.Second)
		for time.Now().Before(deadline) {
			if raw, e := os.ReadFile(filepath.Join(state, "boundary.json")); e == nil && json.Unmarshal(raw, &boundary) == nil {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if boundary["run_id"] == "" {
			cmd.Process.Kill()
			cmd.Wait()
			log.Close()
			t.Fatal("boundary not reached; inspect", state)
		}
		// Inspect the state actually committed by the production callback.
		raw, e := os.ReadFile(filepath.Join(state, "state.json"))
		if e != nil {
			t.Fatal(e)
		}
		var persisted State
		if err = json.Unmarshal(raw, &persisted); err != nil {
			t.Fatal(err)
		}
		run := boundary["run_id"]
		cp := persisted.MacCheckpoints[run]
		if cp.Validate() != nil || cp.Ownership.Session != "workflow-native-"+run {
			t.Fatal("invalid persisted checkpoint", cp)
		}
		_, fenceErr := os.Stat(fence)
		if phase == "closed" && fenceErr != nil || phase != "closed" && !os.IsNotExist(fenceErr) {
			t.Fatal("wrong real fence boundary", phase, fenceErr)
		}
		if err = cmd.Process.Kill(); err != nil {
			t.Fatal(err)
		}
		cmd.Wait()
		log.Close()
		// Stop only this private proxy if it survived. The daemon stays alive.
		proxy, live, e := checkpointProcess(cp.Ownership.Client.PID)
		proxySurvived := live
		if e != nil {
			t.Fatal(e)
		}
		if live {
			if proxy != cp.Ownership.Client {
				t.Fatal("refusing changed proxy")
			}
			if err = syscall.Kill(-cp.Ownership.ProcessGroup, syscall.SIGKILL); err != nil {
				t.Fatal(err)
			}
		}
		for i := 0; i < 100; i++ {
			_, live, e = checkpointProcess(cp.Ownership.Client.PID)
			if e != nil {
				t.Fatal(e)
			}
			if !live {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		s, e := New(state, filepath.Join(root, "work/tools/go/bin/go"), filepath.Join(root, "work/venv/bin/cua-driver"))
		if e != nil {
			t.Fatal(e)
		}
		s.NativeSocket = filepath.Join(cache, "cua-driver/cua-driver.sock")
		call := func(op string, args map[string]any) any {
			v, e := s.Call(context.Background(), "owner", op, args)
			if e != nil {
				s.Close()
				t.Fatal(phase, op, e)
			}
			return v
		}
		original := s.state.Captures[run]
		if original.State != "interrupted" || !original.cleanupUnresolved() {
			s.Close()
			t.Fatal("restart did not retain uncertainty")
		}
		v := call("capture.verify_cleanup", map[string]any{"account_id": "native", "run_id": run}).(CaptureRecord)
		proof := s.state.MacCleanupReceipts[run].Proof
		if v.State != "interrupted" || v.CleanupError != original.CleanupError || v.CleanupVerification == nil || proof.Method != cua.NativeCheckpointCleanupMethod || proof.OriginalDaemonGone || !proof.ProxyGroupGone || proof.ActionReplayed || proof.OutcomeVerified {
			s.Close()
			t.Fatal(v, proof)
		}
		if phase == "prepared" && (!proof.NoToolsDispatched || proof.SessionEndAcknowledged) || phase != "prepared" && (!proof.SessionEndAcknowledged || proof.NoToolsDispatched) {
			s.Close()
			t.Fatal("wrong recovery basis", phase, proof)
		}
		daemon, live, e := checkpointProcess(cp.Ownership.Daemon.PID)
		if e != nil || !live || daemon != cp.Ownership.Daemon {
			s.Close()
			t.Fatal("shared daemon changed")
		}
		if _, e = os.Stat(fence); !os.IsNotExist(e) {
			s.Close()
			t.Fatal("recovered fence remains", e)
		}
		start := call("capture.start", map[string]any{"account_id": "native"}).(map[string]any)
		if start["binding"].(cua.NativeBinding) != baseline.Binding {
			s.Close()
			t.Fatal("app/window binding changed")
		}
		fresh := start["run_id"].(string)
		snap := call("capture.action", map[string]any{"account_id": "native", "run_id": fresh, "tool": "desktop_snapshot", "arguments": map[string]any{}}).(map[string]any)
		if len(snap["images"].([]string)) == 0 {
			s.Close()
			t.Fatal("reattached pixels missing")
		}
		if !reflect.DeepEqual(values(snap["result"].(map[string]any)["nodes"].([]cua.NativeNode)), expected) {
			s.Close()
			t.Fatal("app values changed across crash recovery")
		}
		call("capture.stop", map[string]any{"account_id": "native", "run_id": fresh})
		s.Close()
		s, e = New(state, "missing-go", "missing-cua")
		if e != nil {
			t.Fatal(e)
		}
		if !s.state.Captures[run].CleanupVerification.VerifiedAt.Equal(v.CleanupVerification.VerifiedAt) {
			s.Close()
			t.Fatal("receipt not durable")
		}
		s.Close()
		cases = append(cases, map[string]any{"phase": phase, "run_id": run, "checkpoint": cp, "proof": proof, "proxy_survived": proxySurvived, "shared_daemon_preserved": true, "receipt_survived_restart": true, "fresh_capture_succeeded": true, "app_binding_and_values_preserved": true})
		t.Log("verified real crash at", phase, "run", run, "proxy", strconv.Itoa(cp.Ownership.Client.PID))
	}
	report["all_checks_passed"] = true
}
