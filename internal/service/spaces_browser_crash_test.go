//go:build darwin || linux

package service

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/cua"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/storage"
)

func TestSpacesBrowserCrashChild(t *testing.T) {
	phase := os.Getenv("WORKFLOW_SPACES_CRASH_CHILD")
	if phase == "" {
		t.Skip("private crash child")
	}
	state := os.Getenv("WORKFLOW_SPACES_CRASH_STATE")
	raw, err := os.ReadFile(os.Getenv("WORKFLOW_SPACES_BROWSER_CONFIG"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg cua.SpacesBrowserConfig
	if err = json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	s, err := New(state, "missing-go", "missing-direct")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.SpacesBrowser = cfg
	s.spacesBrowserBoundary = func(run, at string) {
		if at != phase {
			return
		}
		if err := storage.WriteJSON(filepath.Join(state, "boundary.json"), map[string]string{"run_id": run, "phase": phase}); err != nil {
			t.Fatal(err)
		}
		for {
			time.Sleep(time.Second)
		}
	}
	for _, request := range []struct {
		op   string
		args map[string]any
	}{
		{"environment.put", map[string]any{"id": "env", "kind": "browser", "browser_runtime": "spaces", "origins": []string{"http://127.0.0.1:7320"}}},
		{"account.put", map[string]any{"id": "a", "environment_id": "env"}},
		{"capture.start", map[string]any{"account_id": "a"}},
	} {
		if _, err = s.Call(context.Background(), "owner", request.op, request.args); err != nil {
			t.Fatal(err)
		}
	}
	t.Fatal("boundary not reached")
}

// Explicit test cleanup of exact recorded child identities only. The public
// verification API remains read-only; it does not perform these signals.
func testStopSpacesProcess(t *testing.T, p cua.OwnedProcess) {
	t.Helper()
	if !testSpacesProcessLive(p) {
		return
	}
	if err := syscall.Kill(p.PID, syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) && testSpacesProcessLive(p) {
		time.Sleep(50 * time.Millisecond)
	}
	if testSpacesProcessLive(p) {
		if err := syscall.Kill(p.PID, syscall.SIGKILL); err != nil {
			t.Fatal(err)
		}
	}
}
func TestSpacesBrowserRealCrashRecovery(t *testing.T) {
	if os.Getenv("WORKFLOW_TEST_SPACES_CRASH") != "1" {
		t.Skip("explicit local signed-runtime test")
	}
	raw, err := os.ReadFile(os.Getenv("WORKFLOW_SPACES_BROWSER_CONFIG"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg cua.SpacesBrowserConfig
	if err = json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	base, err := os.MkdirTemp(filepath.Join(root, "work"), "spaces-crash-")
	if err != nil {
		t.Fatal(err)
	}
	cases := []map[string]any{}
	report := map[string]any{"passed": false, "scope": "Actual coordinator SIGKILL at six durable phases, real private Spaces runtime, current Mac or Linux host only; no vault setup or credential delivery"}
	defer func() {
		report["cases"] = cases
		storage.WriteJSON(filepath.Join(root, "outputs/spaces-browser-crash-checks.json"), report)
	}()
	for _, phase := range []string{"not-started", "prepared", "runtime-started", "client-started", "dispatch-enabled", "browser-owned"} {
		state := filepath.Join(base, phase)
		if err = os.Mkdir(state, 0700); err != nil {
			t.Fatal(err)
		}
		log, err := os.Create(filepath.Join(state, "child.log"))
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(os.Args[0], "-test.run=^TestSpacesBrowserCrashChild$", "-test.v")
		cmd.Env = append(os.Environ(), "WORKFLOW_SPACES_CRASH_CHILD="+phase, "WORKFLOW_SPACES_CRASH_STATE="+state)
		cmd.Stdout = log
		cmd.Stderr = log
		if err = cmd.Start(); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		var boundary map[string]string
		deadline := time.Now().Add(40 * time.Second)
		for time.Now().Before(deadline) {
			raw, e := os.ReadFile(filepath.Join(state, "boundary.json"))
			if e == nil && json.Unmarshal(raw, &boundary) == nil {
				break
			}
			select {
			case <-done:
				log.Close()
				t.Fatal("child exited", phase, state)
			default:
			}
			time.Sleep(30 * time.Millisecond)
		}
		if boundary["run_id"] == "" {
			cmd.Process.Kill()
			<-done
			log.Close()
			t.Fatal("boundary timeout", phase)
		}
		beforeRaw, err := os.ReadFile(filepath.Join(state, "state.json"))
		if err != nil {
			t.Fatal(err)
		}
		var before State
		if json.Unmarshal(beforeRaw, &before) != nil {
			t.Fatal("invalid state")
		}
		run := boundary["run_id"]
		cp := before.SpacesBrowserOwnership[run]
		if cp == nil || cp.Phase != phase {
			t.Fatal("checkpoint missing")
		}
		cmd.Process.Kill()
		<-done
		log.Close()
		s, err := New(state, "missing-go", "missing-direct")
		if err != nil {
			t.Fatal(err)
		}
		s.SpacesBrowser = cfg
		rec := s.state.Captures[run]
		if rec.State != "interrupted" || !rec.cleanupUnresolved() {
			t.Fatal("restart lost fence")
		}
		if _, err = s.Call(context.Background(), "owner", "capture.start", map[string]any{"account_id": "a"}); err == nil || !strings.Contains(err.Error(), "cleanup") {
			t.Fatal("new capture escaped fence", err)
		}
		args := map[string]any{"account_id": "a", "run_id": run}
		if phase != "not-started" && phase != "prepared" {
			if !testSpacesProcessLive(cp.Runtime) {
				t.Fatal("expected surviving private runtime", phase)
			}
			if _, err = s.Call(context.Background(), "owner", "capture.verify_cleanup", args); err == nil {
				t.Fatal("live runtime cleared")
			}
			testStopSpacesProcess(t, cp.Runtime)
			if cp.Client != nil {
				testStopSpacesProcess(t, *cp.Client)
			}
			if cp.Browser != nil {
				testStopSpacesProcess(t, cua.OwnedProcess{PID: cp.Browser.PID, Identity: cp.Browser.Identity})
			}
		}
		deadline = time.Now().Add(10 * time.Second)
		for {
			_, err = s.Call(context.Background(), "owner", "capture.verify_cleanup", args)
			if err == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("cleanup proof failed", phase, err)
			}
			time.Sleep(100 * time.Millisecond)
		}
		verified := s.state.Captures[run]
		if verified.State != "interrupted" || verified.CleanupError != rec.CleanupError || verified.CleanupVerification == nil || verified.cleanupUnresolved() {
			t.Fatal("history or receipt incorrect")
		}
		reopened, err := s.Call(context.Background(), "owner", "capture.start", map[string]any{"account_id": "a"})
		if err != nil {
			t.Fatal("new capture after proof", err)
		}
		newRun := reopened.(map[string]any)["run_id"].(string)
		if _, err = s.Call(context.Background(), "owner", "capture.stop", map[string]any{"account_id": "a", "run_id": newRun}); err != nil {
			t.Fatal(err)
		}
		if s.state.Captures[newRun].cleanupUnresolved() {
			t.Fatal("new capture cleanup unverified")
		}
		if err = s.Close(); err != nil {
			t.Fatal(err)
		}
		cases = append(cases, map[string]any{"phase": phase, "actual_coordinator_kill": true, "restart_fenced": true, "live_controller_refused": phase != "not-started" && phase != "prepared", "owner_proof_then_fresh_capture": true, "history_preserved": true})
		t.Log("verified", phase)
	}
	report["passed"] = true
}
