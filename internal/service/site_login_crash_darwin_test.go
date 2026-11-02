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

	"github.com/HaniLabs/Toolify-sanitized-review/internal/cua"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/keyvault"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/storage"
)

func TestSiteLoginCrashChild(t *testing.T) {
	phase := os.Getenv("WORKFLOW_SITE_LOGIN_CRASH_CHILD")
	if phase == "" {
		t.Skip("private crash child")
	}
	state := os.Getenv("WORKFLOW_SITE_LOGIN_CRASH_STATE")
	raw, err := os.ReadFile(os.Getenv("WORKFLOW_SPACES_BROWSER_CONFIG"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg cua.SpacesBrowserConfig
	if json.Unmarshal(raw, &cfg) != nil {
		t.Fatal("runtime config")
	}
	s, err := New(state, "missing-go", "missing-direct")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.SpacesBrowser = cfg
	installSyntheticSiteLogin(s, cfg)
	s.siteLoginBoundary = func(run, at string) {
		if at == phase {
			if err := storage.WriteJSON(filepath.Join(state, "boundary.json"), map[string]string{"run_id": run, "phase": at}); err != nil {
				t.Fatal(err)
			}
			for {
				time.Sleep(time.Second)
			}
		}
	}
	call := func(op string, args map[string]any) any {
		r, e := s.Call(context.Background(), "owner", op, args)
		if e != nil {
			t.Fatal(e)
		}
		return r
	}
	call("environment.put", map[string]any{"id": "env", "kind": "browser", "browser_runtime": "spaces", "profile": "site-login-crash", "origins": []string{"http://127.0.0.1:7320"}})
	call("account.put", map[string]any{"id": "a", "environment_id": "env", "sign_in_url": "http://127.0.0.1:7320/private", "identity_url": "http://127.0.0.1:7320/api/whoami", "expected_identity": "fixture-alice"})
	run := call("capture.start", map[string]any{"account_id": "a"}).(map[string]any)["run_id"].(string)
	args := map[string]any{"account_id": "a", "run_id": run, "expected_revision": 1}
	v := call("auth.login.request", args).(SiteLoginView)
	args["attempt_id"] = v.ID
	args["approved_in_cua"] = true
	call("auth.login.continue", args)
	t.Fatal("boundary not reached")
}

func TestSiteLoginRealCoordinatorCrash(t *testing.T) {
	if os.Getenv("WORKFLOW_TEST_SITE_LOGIN_CRASH") != "1" {
		t.Skip("explicit real-runtime crash check with synthetic broker replies")
	}
	raw, err := os.ReadFile(os.Getenv("WORKFLOW_SPACES_BROWSER_CONFIG"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg cua.SpacesBrowserConfig
	if json.Unmarshal(raw, &cfg) != nil {
		t.Fatal("runtime config")
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	base, err := os.MkdirTemp(filepath.Join(root, "work"), "login-crash-")
	if err != nil {
		t.Fatal(err)
	}
	cases := []map[string]any{}
	report := map[string]any{"passed": false, "scope": "Actual coordinator SIGKILL, real owned Cua browser/runtime and durable restart/cleanup at four login phases. Broker pending/fill replies are synthetic; no live approval or password delivery."}
	defer func() {
		report["cases"] = cases
		storage.WriteJSON(filepath.Join(root, "outputs/site-login-crash-checks.json"), report)
	}()
	for _, phase := range []string{"requesting", "awaiting-approval", "filling", "filled-unverified"} {
		ok := t.Run(phase, func(t *testing.T) {
			state := filepath.Join(base, phase)
			if err := os.Mkdir(state, 0700); err != nil {
				t.Fatal(err)
			}
			log, err := os.Create(filepath.Join(state, "child.log"))
			if err != nil {
				t.Fatal(err)
			}
			defer log.Close()
			cmd := exec.Command(os.Args[0], "-test.run=^TestSiteLoginCrashChild$", "-test.v")
			cmd.Env = append(os.Environ(), "WORKFLOW_SITE_LOGIN_CRASH_CHILD="+phase, "WORKFLOW_SITE_LOGIN_CRASH_STATE="+state)
			cmd.Stdout = log
			cmd.Stderr = log
			if err = cmd.Start(); err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() { cmd.Wait(); close(done) }()
			defer func() { cmd.Process.Kill(); <-done }()
			var boundary map[string]string
			deadline := time.Now().Add(40 * time.Second)
			for time.Now().Before(deadline) {
				data, e := os.ReadFile(filepath.Join(state, "boundary.json"))
				if e == nil && json.Unmarshal(data, &boundary) == nil {
					break
				}
				select {
				case <-done:
					t.Fatal("child exited before boundary", state)
				default:
				}
				time.Sleep(30 * time.Millisecond)
			}
			run := boundary["run_id"]
			if run == "" {
				t.Fatal("boundary timeout", state)
			}
			data, err := os.ReadFile(filepath.Join(state, "state.json"))
			if err != nil {
				t.Fatal(err)
			}
			var before State
			if json.Unmarshal(data, &before) != nil {
				t.Fatal("private state invalid")
			}
			login := before.SiteLogins[run]
			cp := before.SpacesBrowserOwnership[run]
			if login.Attempt.Phase != phase || cp == nil || cp.Browser == nil || login.Attempt.Plan.TargetID == "" {
				t.Fatal("durable login/browser binding missing")
			}
			defer testStopSpacesProcess(t, cp.Runtime)
			if cp.Client != nil {
				defer testStopSpacesProcess(t, *cp.Client)
			}
			defer testStopSpacesProcess(t, cua.OwnedProcess{PID: cp.Browser.PID, Identity: cp.Browser.Identity})
			if err = cmd.Process.Kill(); err != nil {
				t.Fatal(err)
			}
			<-done
			s, err := New(state, "missing-go", "missing-direct")
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			s.SpacesBrowser = cfg
			args := map[string]any{"account_id": "a", "run_id": run}
			value, err := s.Call(context.Background(), "owner", "auth.login.get", args)
			if err != nil {
				t.Fatal(err)
			}
			expected := "interrupted"
			if phase == "filled-unverified" {
				expected = phase
			}
			v := value.(SiteLoginView)
			if v.Phase != expected || v.IdentityVerified || v.ID != login.ID {
				t.Fatal("login history lost or promoted", v)
			}
			if _, err = s.Call(context.Background(), "owner", "auth.login.continue", map[string]any{"account_id": "a", "run_id": run, "expected_revision": 1, "attempt_id": login.ID, "approved_in_cua": true}); err == nil {
				t.Fatal("restarted login replayed")
			}
			if !s.state.Captures[run].cleanupUnresolved() {
				t.Fatal("restart lost browser fence")
			}
			if _, err = s.Call(context.Background(), "owner", "capture.start", map[string]any{"account_id": "a"}); err == nil {
				t.Fatal("new capture escaped cleanup fence")
			}
			if !testSpacesProcessLive(cp.Runtime) {
				t.Fatal("expected surviving owned runtime")
			}
			if _, err = s.Call(context.Background(), "owner", "capture.verify_cleanup", args); err == nil {
				t.Fatal("live runtime cleared")
			}
			testStopSpacesProcess(t, cp.Runtime)
			if cp.Client != nil {
				testStopSpacesProcess(t, *cp.Client)
			}
			testStopSpacesProcess(t, cua.OwnedProcess{PID: cp.Browser.PID, Identity: cp.Browser.Identity})
			deadline = time.Now().Add(10 * time.Second)
			for {
				_, err = s.Call(context.Background(), "owner", "capture.verify_cleanup", args)
				if err == nil {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal(err)
				}
				time.Sleep(100 * time.Millisecond)
			}
			fresh, err := s.Call(context.Background(), "owner", "capture.start", map[string]any{"account_id": "a"})
			if err != nil {
				t.Fatal(err)
			}
			freshRun := fresh.(map[string]any)["run_id"].(string)
			if _, err = s.Call(context.Background(), "owner", "capture.stop", map[string]any{"account_id": "a", "run_id": freshRun}); err != nil {
				t.Fatal(err)
			}
			if s.state.SiteLogins[run].Attempt.Plan != login.Attempt.Plan {
				t.Fatal("private login history rewritten")
			}
			cases = append(cases, map[string]any{"phase": phase, "actual_coordinator_kill": true, "restart_no_replay": true, "live_runtime_fenced": true, "owner_cleanup_then_fresh_capture": true, "history_preserved": true, "identity_not_promoted": true})
		})
		if !ok {
			return
		}
	}
	report["passed"] = true
}

func installSyntheticSiteLogin(s *Service, cfg cua.SpacesBrowserConfig) {
	// Only the broker replies are synthetic. No live provider consent or fill
	// tool is invoked, and this does not simulate biometric approval.
	s.siteLoginFactory = func(b *cua.Browser, a Account, journal func(keyvault.LoginAttempt) error) (siteLoginSession, error) {
		space := b.Binding["spaces_browser"].(map[string]any)["space"].(string)
		p := keyvault.LoginPlan{Provider: keyvault.Config{Binary: cfg.CLI, Home: cfg.Home}, Account: a.ID, Revision: "1", URL: a.SignInURL, Actor: "owner", Space: space, Session: b.Session, TargetID: b.TargetID, TabID: b.TabID}
		return keyvault.NewLogin(p, journal, func(context.Context) keyvault.Report { return keyvault.Report{RequestsReady: true} }, func(_ context.Context, _ keyvault.LoginPlan, id string) ([]byte, error) {
			if id == "" {
				return json.Marshal(map[string]any{"status": "pending", "space": p.Space, "url": p.URL, "request_id": "synthetic-private-request"})
			}
			return json.Marshal(map[string]any{"status": "filled", "space": p.Space, "origin": "http://127.0.0.1:7320", "session": p.Session, "target_id": p.TargetID, "tab_id": p.TabID, "submitted": false})
		})
	}
}
