package service

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/spaces"
)

func TestSpaceRestartRetainsPrivateOwnershipAndRefusesLegacyCleanup(t *testing.T) {
	root := t.TempDir()
	s, err := New(root, "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	env := desktopTestEnv()
	s.state.Environments[env.ID] = env
	s.state.Accounts["a"] = Account{ID: "a", EnvironmentID: env.ID, State: "active"}
	s.state.Captures["run"] = CaptureRecord{RunID: "run", AccountID: "a", EnvironmentID: env.ID, State: "running"}
	s.state.SpaceOwnership["run"] = &spaces.Ownership{PID: 42, Identity: "42:1:1", ProcessGroup: 42, Target: *env.Space, Home: "/private/config", StateDir: "/private/state", Binary: "/private/cua", HostOS: "darwin"}
	if err = s.save(); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s, err = New(root, "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.state.SpaceOwnership["run"].PID != 42 || !s.state.Captures["run"].cleanupUnresolved() {
		t.Fatal("restart lost ownership or fence")
	}
	record, err := s.Call(context.Background(), "owner", "capture.get", map[string]any{"account_id": "a", "run_id": "run"})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(record)
	var public map[string]any
	json.Unmarshal(raw, &public)
	if public["space_ownership"] != nil || public["identity"] != nil {
		t.Fatal("private ownership leaked")
	}
	delete(s.state.SpaceOwnership, "run")
	if _, err = s.Call(context.Background(), "owner", "capture.verify_cleanup", map[string]any{"account_id": "a", "run_id": "run"}); err == nil {
		t.Fatal("legacy capture cleared")
	}
	if !s.state.Captures["run"].cleanupUnresolved() || s.leases[env.ID] != "" {
		t.Fatal("failure cleared fence or leaked lease")
	}
	if _, err = s.startSpaceCapture(context.Background(), s.state.Accounts["a"], env, ""); err == nil {
		t.Fatal("fence bypassed")
	}
}
