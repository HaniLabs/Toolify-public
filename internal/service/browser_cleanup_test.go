package service

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/cua"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

func TestBrowserRestartFencesCaptureAndRetainsPrivateOwnership(t *testing.T) {
	root := t.TempDir()
	s, err := New(root, "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	s.state.Environments["env"] = Environment{ID: "env", Kind: "browser", Origins: []string{"http://127.0.0.1:7320"}}
	s.state.Accounts["a"] = Account{ID: "a", EnvironmentID: "env", State: "active"}
	s.state.Captures["run"] = CaptureRecord{RunID: "run", AccountID: "a", EnvironmentID: "env", State: "running"}
	s.state.BrowserOwnership["run"] = &cua.BrowserOwnership{PID: 42, ProcessGroup: 42, Identity: "42:1:1", ProfileDirectory: "/private/owned-profile"}
	if err = s.save(); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s, err = New(root, "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if !s.state.Captures["run"].cleanupUnresolved() || s.state.BrowserOwnership["run"].PID != 42 {
		t.Fatal("restart lost ownership or fence")
	}
	if _, err = s.startCapture(s.state.Accounts["a"], s.state.Environments["env"]); err == nil || !strings.Contains(err.Error(), "cleanup remains unverified") {
		t.Fatal("restart admitted new browser", err)
	}
	delete(s.state.BrowserOwnership, "run")
	if _, err = s.Call(context.Background(), "owner", "capture.verify_cleanup", map[string]any{"account_id": "a", "run_id": "run"}); err == nil {
		t.Fatal("legacy capture without ownership cleared")
	}
	if !s.state.Captures["run"].cleanupUnresolved() {
		t.Fatal("failed proof changed fence")
	}
}
func TestLegacyBrowserRestartUncertaintyIsNotSilentlyCleared(t *testing.T) {
	s, err := New(t.TempDir(), "go", "cua")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.state.Captures["old"] = CaptureRecord{RunID: "old", State: "interrupted", Error: "service restarted before capture completed; trailing evidence and runtime shutdown unverified"}
	if err = s.recoverCaptures(); err != nil {
		t.Fatal(err)
	}
	if !s.state.Captures["old"].cleanupUnresolved() {
		t.Fatal("historical restart uncertainty lost")
	}
}

func TestUnresolvedBrowserCleanupFencesJobsAndScheduleDispatch(t *testing.T) {
	s, _ := accountFixture(t)
	a := s.state.Accounts["a"]
	env := s.state.Environments[a.EnvironmentID]
	spec := workflow.Spec{Name: "read", AccountID: a.ID, Mode: "http", ReadOnly: true, TimeoutSeconds: 1, AllowedOrigins: env.Origins, Evidence: []string{"run/event"}, Source: "package main\nfunc main(){}"}
	v, err := s.Workflows.Create(spec)
	if err != nil {
		t.Fatal(err)
	}
	s.state.Captures["old"] = CaptureRecord{RunID: "old", AccountID: a.ID, EnvironmentID: env.ID, State: "interrupted", CleanupError: "unverified browser"}
	if _, err = s.enqueue(a, env, "owner", v.ID, json.RawMessage(`{}`)); err == nil || !strings.Contains(err.Error(), "prior cleanup unverified") {
		t.Fatal("job bypassed cleanup fence", err)
	}
	s.state.Schedules["schedule"] = Schedule{ID: "schedule", AccountID: a.ID, Principal: "owner", AccountRevision: a.Revision, VersionID: v.ID, Enabled: true, Next: time.Now().Add(-time.Second), Input: json.RawMessage(`{}`)}
	s.Tick(context.Background(), time.Now())
	if !strings.Contains(s.state.Schedules["schedule"].LastError, "prior cleanup unverified") || len(s.state.Jobs) != 0 || len(s.leases) != 0 {
		t.Fatal("schedule bypassed cleanup fence", s.state.Schedules["schedule"])
	}
}
