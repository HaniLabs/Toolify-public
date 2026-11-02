//go:build darwin

package service

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/android"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/storage"
)

func TestRemoteAndroidCrashChild(t *testing.T) {
	phase := os.Getenv("WORKFLOW_REMOTE_CRASH_CHILD")
	if phase == "" {
		t.Skip("private crash child only")
	}
	state := os.Getenv("WORKFLOW_REMOTE_CRASH_STATE")
	cfg, err := android.LoadRemoteHostConfig(os.Getenv("WORKFLOW_REMOTE_CRASH_CONFIG"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(state, "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.AndroidRemoteHost = cfg
	s.remoteAndroidBoundary = func(run, at string) {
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
	call := func(op string, args map[string]any) any {
		out, err := s.Call(context.Background(), "owner", op, args)
		if err != nil {
			t.Fatal(op, err)
		}
		return out
	}
	call("environment.put", map[string]any{"id": "remote", "kind": "android-remote", "android_package": "com.android.settings", "android_shared_device_assurance": true, "android_remote": map[string]any{"host_id": cfg.HostID, "host_key_sha256": cfg.HostKeySHA256, "device_id": "phone"}})
	call("account.put", map[string]any{"id": "device", "environment_id": "remote"})
	// The private ADB fixture refuses inventory. For cleanup cases this leaves a
	// real host admission fence without sending commands to any Android device.
	_, err = s.Call(context.Background(), "owner", "capture.start", map[string]any{"account_id": "device"})
	if err == nil {
		t.Fatal("fixture must refuse device admission")
	}
	if phase == "prepared" || phase == "dispatch-enabled" {
		t.Fatal("crash boundary not reached")
	}
	var run string
	for id, r := range s.state.Captures {
		if r.cleanupUnresolved() {
			run = id
		}
	}
	if run == "" {
		t.Fatal("missing uncertain capture")
	}
	call("capture.verify_cleanup", map[string]any{"account_id": "device", "run_id": run, "device_ready_assurance": true})
	t.Fatal("cleanup boundary not reached")
}

func TestRemoteAndroidRealCrashRecovery(t *testing.T) {
	if os.Getenv("WORKFLOW_TEST_REMOTE_CRASH") != "1" {
		t.Skip("explicit restricted SSH crash fixture only")
	}
	cfgPath := os.Getenv("WORKFLOW_REMOTE_CRASH_CONFIG")
	cfg, err := android.LoadRemoteHostConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	base, err := os.MkdirTemp(filepath.Join(root, "work"), "remote-crash-")
	if err != nil {
		t.Fatal(err)
	}
	cases := []map[string]any{}
	report := map[string]any{"passed": false, "scope": "Real coordinator subprocess death and restricted SSH host; rejecting private ADB fixture; no Android UI or physical device proof", "cases": cases}
	defer func() {
		report["cases"] = cases
		storage.WriteJSON(filepath.Join(root, "outputs/android-remote-crash-checks.json"), report)
	}()
	for _, phase := range []string{"prepared", "dispatch-enabled", "cleanup-receipt", "cleanup-committed"} {
		state := filepath.Join(base, phase)
		if err := os.Mkdir(state, 0700); err != nil {
			t.Fatal(err)
		}
		log, err := os.Create(filepath.Join(state, "child.log"))
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(os.Args[0], "-test.run=^TestRemoteAndroidCrashChild$", "-test.v")
		cmd.Env = append(os.Environ(), "WORKFLOW_REMOTE_CRASH_CHILD="+phase, "WORKFLOW_REMOTE_CRASH_STATE="+state, "WORKFLOW_REMOTE_CRASH_CONFIG="+cfgPath)
		cmd.Stdout = log
		cmd.Stderr = log
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		var boundary map[string]string
		deadline := time.Now().Add(40 * time.Second)
		for time.Now().Before(deadline) {
			if raw, e := os.ReadFile(filepath.Join(state, "boundary.json")); e == nil && json.Unmarshal(raw, &boundary) == nil {
				break
			}
			select {
			case <-done:
				log.Close()
				t.Fatal("child exited before boundary", phase, state)
			default:
			}
			time.Sleep(40 * time.Millisecond)
		}
		if boundary["run_id"] == "" {
			cmd.Process.Kill()
			<-done
			log.Close()
			t.Fatal("boundary timeout", phase, state)
		}
		raw, err := os.ReadFile(filepath.Join(state, "state.json"))
		if err != nil {
			t.Fatal(err)
		}
		var before State
		if json.Unmarshal(raw, &before) != nil {
			t.Fatal("invalid state")
		}
		run := boundary["run_id"]
		cp := before.AndroidRemoteCheckpoints[run]
		if cp.EnvironmentID != "remote" || (phase == "prepared") != (cp.Phase == "prepared-v1") {
			t.Fatal("checkpoint mismatch")
		}
		if before.Captures[run].CleanupVerification != nil {
			t.Fatal("local fence settled before host commit")
		}
		if err := cmd.Process.Kill(); err != nil {
			t.Fatal(err)
		}
		<-done
		log.Close()
		s, err := New(state, "missing-go", "missing-cua")
		if err != nil {
			t.Fatal(err)
		}
		s.AndroidRemoteHost = cfg
		previous := s.state.Captures[run]
		if !previous.cleanupUnresolved() {
			s.Close()
			t.Fatal("restart lost fence")
		}
		if _, err := s.Call(context.Background(), "owner", "capture.start", map[string]any{"account_id": "device"}); err == nil {
			s.Close()
			t.Fatal("replayed admission")
		}
		if phase == "prepared" {
			s.AndroidRemoteHost = nil
		}
		args := map[string]any{"account_id": "device", "run_id": run}
		if phase != "prepared" {
			args["device_ready_assurance"] = true
		}
		var out any
		for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); {
			out, err = s.Call(context.Background(), "owner", "capture.verify_cleanup", args)
			if err == nil {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if err != nil {
			s.Close()
			t.Fatal("cleanup", phase, err)
		}
		result := out.(CaptureRecord)
		if result.cleanupUnresolved() || result.CleanupVerification == nil || result.State != previous.State || result.Error != previous.Error || result.CleanupError != previous.CleanupError {
			s.Close()
			t.Fatal("history or cleanup incorrect")
		}
		if len(s.state.Captures) != 1 {
			s.Close()
			t.Fatal("unexpected capture replay")
		}
		if phase != "prepared" {
			owned := before.AndroidRemoteOwnership[run]
			delayed, err := android.StartRemoteControl(context.Background(), cfg, owned.DeviceID, owned.SessionID, func(android.RemoteOwnership) error { return nil })
			if delayed != nil {
				delayed.Close()
			}
			if err == nil {
				s.Close()
				t.Fatal("delayed control session resurrected")
			}
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		cases = append(cases, map[string]any{"phase": phase, "real_coordinator_killed": true, "persisted_fence_after_restart": true, "owner_cleanup_passed": true, "historical_error_preserved": true, "no_capture_replay": true, "late_session_fenced": phase != "prepared"})
	}
	report["passed"] = true
}
