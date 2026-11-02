package service

import (
	"context"
	"runtime"
	"strings"
	"testing"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/cua"
)

func TestSpacesBrowserEnvironmentAndOnboarding(t *testing.T) {
	s, err := New(t.TempDir(), "missing", "missing")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, env := range []Environment{{ID: "a", Kind: "browser", Origins: []string{"http://127.0.0.1"}, BrowserRuntime: "other"}, {ID: "a", Kind: "linux-space", BrowserRuntime: "spaces"}} {
		if validateEnvironment(env) == nil {
			t.Fatal("invalid runtime accepted")
		}
	}
	result, err := s.Call(context.Background(), "owner", "account.create", map[string]any{"id": "a", "origins": []string{"http://127.0.0.1"}, "browser_runtime": "spaces"})
	if err != nil {
		t.Fatal(err)
	}
	env := result.(map[string]any)["environment"].(Environment)
	if env.BrowserRuntime != "spaces" {
		t.Fatal("runtime lost")
	}
	if _, err = s.Call(context.Background(), "owner", "capture.start", map[string]any{"account_id": "a"}); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Fatal("unconfigured provider did not refuse", err)
	}
}
func TestSpacesBrowserRestartCheckpointAndNoDispatchRecovery(t *testing.T) {
	if !cua.BrowserHostSupported() {
		t.Skip("supported host recovery adapter")
	}
	for _, phase := range []string{"not-started", "prepared", "runtime-started", "client-started", "dispatch-enabled", "browser-owned"} {
		t.Run(phase, func(t *testing.T) {
			root := t.TempDir()
			s, err := New(root, "missing", "missing")
			if err != nil {
				t.Fatal(err)
			}
			s.state.Environments["env"] = Environment{ID: "env", Kind: "browser", BrowserRuntime: "spaces", Origins: []string{"http://127.0.0.1"}}
			s.state.Accounts["a"] = Account{ID: "a", EnvironmentID: "env", State: "active"}
			s.state.Captures["run"] = CaptureRecord{RunID: "run", AccountID: "a", EnvironmentID: "env", State: "starting"}
			s.state.SpacesBrowserOwnership["run"] = &cua.SpacesBrowserOwnership{HostOS: runtime.GOOS, Phase: phase}
			if err = s.save(); err != nil {
				t.Fatal(err)
			}
			s.Close()
			s, err = New(root, "missing", "missing")
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if !s.state.Captures["run"].cleanupUnresolved() || s.state.SpacesBrowserOwnership["run"].Phase != phase {
				t.Fatal("checkpoint or fence lost")
			}
			if _, err = s.Call(context.Background(), "owner", "capture.start", map[string]any{"account_id": "a"}); err == nil {
				t.Fatal("fenced work admitted")
			}
			_, err = s.Call(context.Background(), "owner", "capture.verify_cleanup", map[string]any{"account_id": "a", "run_id": "run"})
			if phase == "not-started" {
				if err != nil {
					t.Fatal(err)
				}
				if s.state.Captures["run"].cleanupUnresolved() {
					t.Fatal("no dispatch fence retained")
				}
			} else {
				if err == nil {
					t.Fatal("incomplete checkpoint cleared")
				}
			}
		})
	}
}
