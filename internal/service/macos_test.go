package service

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/cua"
)

func TestMacEnvironmentAuthorityAndUnsupportedContracts(t *testing.T) {
	s, err := New(t.TempDir(), "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	call := func(principal, op string, args map[string]any) error {
		_, e := s.Call(context.Background(), principal, op, args)
		return e
	}
	target := map[string]any{"bundle_id": "org.example.Catalog", "window_title": "Catalog"}
	if err = call("owner", "environment.put", map[string]any{"id": "env", "kind": "macos-native", "macos": target}); err != nil {
		t.Fatal(err)
	}
	if err = call("owner", "environment.put", map[string]any{"id": "duplicate", "kind": "macos-native", "macos": map[string]any{"bundle_id": "org.example.Catalog", "window_title": "Other"}}); err == nil {
		t.Fatal("same app admitted to two environments")
	}
	for _, bad := range []Environment{
		{ID: "x", Kind: "macos-native"},
		{ID: "x", Kind: "browser", Origins: []string{"https://example.com"}, MacOS: &cua.NativeTarget{BundleID: "org.example.App", WindowTitle: "x"}},
		{ID: "x", Kind: "macos-native", MacOS: &cua.NativeTarget{BundleID: "org.example.App", WindowTitle: "x"}, Origins: []string{"https://example.com"}},
		{ID: "x", Kind: "macos-native", MacOS: &cua.NativeTarget{BundleID: "org.example.App", WindowTitle: "x"}, AndroidPackage: "com.android.settings"},
	} {
		if validateEnvironment(bad) == nil {
			t.Fatal("invalid native configuration admitted", bad)
		}
	}
	if err = call("owner", "account.put", map[string]any{"id": "bad", "environment_id": "env", "expected_identity": "someone"}); err == nil {
		t.Fatal("native auth claimed")
	}
	if err = call("owner", "account.put", map[string]any{"id": "a", "environment_id": "env", "principals": []string{"reader"}, "grants": map[string]any{"reader": []string{"capture.action"}}}); err != nil {
		t.Fatal(err)
	}
	for _, op := range []string{"workflow.create", "auth.handoff", "job.takeover", "schedule.create"} {
		if err = call("owner", op, map[string]any{"account_id": "a"}); err == nil || !strings.Contains(err.Error(), "not implemented") {
			t.Fatal(op, err)
		}
	}
	for _, op := range []string{"task.list", "workflow.list", "job.list"} {
		if err = call("owner", op, map[string]any{"account_id": "a"}); err != nil {
			t.Fatal("inspection should remain available", op, err)
		}
	}
	if err = call("reader", "capture.action", map[string]any{"account_id": "a", "tool": "desktop_snapshot", "arguments": map[string]any{}}); err == nil || !strings.Contains(err.Error(), "evidence.artifact") {
		t.Fatal("native raw content permission bypass", err)
	}
	if err = call("owner", "capture.start", map[string]any{"account_id": "a"}); err == nil {
		t.Fatal("unconfigured native runtime accepted")
	}
	if len(s.captures) != 0 || len(s.leases) != 0 {
		t.Fatal("failed start leaked lease")
	}
}

func TestMacLifecycleCheckpointCannotRegressOrChangeOwnership(t *testing.T) {
	root := t.TempDir()
	s, err := New(root, "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	run := "0123456789abcdef"
	s.state.Environments["env"] = Environment{ID: "env", Kind: "macos-native", MacOS: &cua.NativeTarget{BundleID: "org.example.App", WindowTitle: "App"}}
	s.state.Captures[run] = CaptureRecord{RunID: run, AccountID: "a", EnvironmentID: "env", State: "starting"}
	o := cua.NativeOwnership{Client: cua.OwnedProcess{PID: 42, Identity: "42:1:1"}, Daemon: cua.OwnedProcess{PID: 43, Identity: "43:1:1"}, ProcessGroup: 42, Socket: "/private/test.sock", Session: "workflow-native-" + run}
	cp := cua.NativeCheckpoint{Version: 1, Ownership: o, Phase: "prepared", UpdatedAt: time.Now().UTC(), NoToolsDispatched: true}
	if err = s.recordMacCheckpointLocked(run, cp); err != nil {
		t.Fatal(err)
	}
	active := cp
	active.Phase = "dispatch-enabled"
	active.NoToolsDispatched = false
	if err = s.recordMacCheckpointLocked(run, active); err != nil {
		t.Fatal(err)
	}
	if err = s.recordMacCheckpointLocked(run, cp); err == nil {
		t.Fatal("dispatch admission rolled back")
	}
	closed := active
	closed.Phase = "closed"
	closed.SessionEndAcknowledged = true
	wrong := closed
	wrong.Ownership.Client.Identity = "42:2:1"
	if err = s.recordMacCheckpointLocked(run, wrong); err == nil {
		t.Fatal("checkpoint ownership changed")
	}
	if err = s.recordMacCheckpointLocked(run, closed); err != nil {
		t.Fatal(err)
	}
	if err = s.recordMacCheckpointLocked(run, active); err == nil {
		t.Fatal("closed session reopened")
	}
	s.Close()
	s, err = New(root, "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.state.MacCheckpoints[run].Phase != "closed" || !s.state.Captures[run].cleanupUnresolved() {
		t.Fatal("restart lost closure evidence or interruption")
	}
}

func TestMacRestartRetainsPrivateOwnershipAndUncertainty(t *testing.T) {
	root := t.TempDir()
	s, err := New(root, "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	s.state.Environments["env"] = Environment{ID: "env", Kind: "macos-native", MacOS: &cua.NativeTarget{BundleID: "org.example.App", WindowTitle: "App"}}
	s.state.Accounts["a"] = Account{ID: "a", EnvironmentID: "env", State: "active"}
	s.state.Captures["run"] = CaptureRecord{RunID: "run", AccountID: "a", EnvironmentID: "env", State: "running"}
	s.state.MacOwnership["run"] = &cua.NativeOwnership{Socket: "/private/owned.sock", Session: "workflow-native-0123456789abcdef", Client: cua.OwnedProcess{PID: 42, Identity: "42:1:1"}, Daemon: cua.OwnedProcess{PID: 43, Identity: "43:1:1"}, ProcessGroup: 42}
	if err = s.save(); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s, err = New(root, "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	r := s.state.Captures["run"]
	if r.State != "interrupted" || !r.cleanupUnresolved() || !strings.Contains(r.CleanupError, "macOS") || s.state.MacOwnership["run"].Daemon.PID != 43 {
		t.Fatal(r)
	}
	v, err := s.Call(context.Background(), "owner", "capture.get", map[string]any{"account_id": "a", "run_id": "run"})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(v)
	if strings.Contains(string(raw), "owned.sock") || strings.Contains(string(raw), "43:1:1") {
		t.Fatal("private daemon details leaked")
	}
	delete(s.state.MacOwnership, "run")
	if _, err = s.Call(context.Background(), "owner", "capture.verify_cleanup", map[string]any{"account_id": "a", "run_id": "run"}); err == nil {
		t.Fatal("missing ownership cleared")
	}
	if !s.state.Captures["run"].cleanupUnresolved() || s.leases["env"] != "" {
		t.Fatal("cleanup uncertainty lost or lease leaked")
	}
}

func TestMacLogOptionCannotCrossEnvironmentKinds(t *testing.T) {
	for _, kind := range []string{"browser", "linux-space", "android-emulator"} {
		if validateMacEnvironment(Environment{Kind: kind, MacLogs: true}) == nil {
			t.Fatal("macos_logs admitted for", kind)
		}
	}
}
