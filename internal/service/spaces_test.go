package service

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/spaces"
)

func TestSpaceEnvironmentOwnershipAndUnsupportedContracts(t *testing.T) {
	s, err := New(t.TempDir(), "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	call := func(op string, args map[string]any) error {
		_, err := s.Call(context.Background(), "owner", op, args)
		return err
	}
	target := map[string]any{"name": "local:guest", "window_title": "Window"}
	if err = call("environment.put", map[string]any{"id": "env", "kind": "linux-space", "space": target}); err != nil {
		t.Fatal(err)
	}
	if err = call("environment.put", map[string]any{"id": "duplicate", "kind": "linux-space", "space": target}); err == nil {
		t.Fatal("Space shared across environments")
	}
	for _, bad := range []Environment{{ID: "x", Kind: "linux-space"}, {ID: "x", Kind: "browser", Origins: []string{"https://example.com"}, Space: &spaces.Target{Name: "local:guest", WindowTitle: "x"}}, {ID: "x", Kind: "linux-space", Space: &spaces.Target{Name: "local:guest", WindowTitle: "x"}, Origins: []string{"https://example.com"}}, {ID: "x", Kind: "linux-space", Space: &spaces.Target{Name: "local:guest", WindowTitle: "x"}, AndroidPackage: "com.android.settings"}} {
		if validateEnvironment(bad) == nil {
			t.Fatal("invalid environment accepted", bad)
		}
	}
	if err = call("account.put", map[string]any{"id": "bad", "environment_id": "env", "expected_identity": "someone"}); err == nil {
		t.Fatal("unverified Linux auth admitted")
	}
	if err = call("account.put", map[string]any{"id": "a", "environment_id": "env"}); err != nil {
		t.Fatal(err)
	}
	for _, op := range []string{"auth.handoff", "job.takeover"} {
		if err = call(op, map[string]any{"account_id": "a", "description": "x", "expected": map[string]any{"x": true}}); err == nil {
			t.Fatal("unsupported contract admitted", op)
		}
	}
	if err = call("capture.start", map[string]any{"account_id": "a"}); err == nil {
		t.Fatal("unconfigured runtime accepted")
	}
	if len(s.captures) != 0 || len(s.leases) != 0 {
		t.Fatal("failed start leaked service lease")
	}
	for _, r := range s.state.Captures {
		if r.State != "failed" {
			t.Fatal("failed start not terminal")
		}
	}
}
func TestSpaceRestartNeverClaimsNativeActionCompletion(t *testing.T) {
	root := t.TempDir()
	s, err := New(root, "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	s.state.Environments["env"] = Environment{ID: "env", Kind: "linux-space", Space: &spaces.Target{Name: "local:guest", WindowTitle: "x"}}
	s.state.Captures["run"] = CaptureRecord{RunID: "run", AccountID: "a", EnvironmentID: "env", State: "running"}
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
	if r.State != "interrupted" || r.CleanupError == "" {
		t.Fatal("restart lost uncertainty", r)
	}
	raw, _ := json.Marshal(r)
	if string(raw) == "" {
		t.Fatal("missing record")
	}
}

func TestDBusEnvironmentRequiresLinuxAndRemainsImmutable(t *testing.T) {
	for _, kind := range []string{"browser", "android-emulator"} {
		if validateSpaceEnvironment(Environment{Kind: kind, LinuxDBus: true}) == nil {
			t.Fatal("collector accepted outside Linux", kind)
		}
	}
	s, err := New(t.TempDir(), "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	args := map[string]any{"id": "env", "kind": "linux-space", "space": map[string]any{"name": "local:test", "window_title": "Fixture"}, "linux_dbus": true}
	if _, err = s.Call(context.Background(), "owner", "environment.put", args); err != nil {
		t.Fatal(err)
	}
	if !s.state.Environments["env"].LinuxDBus {
		t.Fatal("opt-in lost")
	}
	args["linux_dbus"] = false
	if _, err = s.Call(context.Background(), "owner", "environment.put", args); err == nil {
		t.Fatal("collector policy mutated")
	}
}
