package service

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/collector"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/cua"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/keyvault"
)

func siteLoginFixture(t *testing.T) (*Service, *Capture, *int) {
	t.Helper()
	s, _ := accountFixture(t)
	a := s.state.Accounts["a"]
	a.SignInURL = "http://127.0.0.1:7320/login"
	a.IdentityURL = "http://127.0.0.1:7320/identity"
	a.ExpectedIdentity = "fixture"
	s.state.Accounts["a"] = a
	env := s.state.Environments[a.EnvironmentID]
	env.BrowserRuntime = "spaces"
	s.state.Environments[env.ID] = env
	ctx, cancel := context.WithCancel(context.Background())
	c := &Capture{ctx: ctx, cancel: cancel, Browser: &cua.Browser{}, Scope: collector.Scope{RunID: "run-login", AccountID: "a", EnvironmentID: env.ID}}
	s.captures[c.Scope.RunID] = c
	s.state.Captures[c.Scope.RunID] = CaptureRecord{RunID: c.Scope.RunID, AccountID: "a", EnvironmentID: env.ID, State: "running"}
	t.Cleanup(func() { s.mu.Lock(); delete(s.captures, c.Scope.RunID); s.mu.Unlock(); cancel() })
	calls := 0
	s.siteLoginFactory = func(_ *cua.Browser, a Account, journal func(keyvault.LoginAttempt) error) (siteLoginSession, error) {
		p := keyvault.LoginPlan{Provider: keyvault.Config{Binary: "/test-provider", Home: "/test-home"}, Account: a.ID, Revision: "1", URL: a.SignInURL, Actor: "owner", Space: "private-space", Session: "private-session", TargetID: "private-target", TabID: "private-tab"}
		return keyvault.NewLogin(p, journal, func(context.Context) keyvault.Report { return keyvault.Report{RequestsReady: true} }, func(_ context.Context, plan keyvault.LoginPlan, id string) ([]byte, error) {
			calls++
			var disk State
			raw, e := os.ReadFile(filepath.Join(s.root, "state.json"))
			if e != nil {
				return nil, e
			}
			if e = json.Unmarshal(raw, &disk); e != nil {
				return nil, e
			}
			r := disk.SiteLogins["run-login"]
			if r.Attempt.Plan != p || r.AccountID != "a" || r.Revision != 1 {
				return nil, errors.New("private journal binding missing")
			}
			if id == "" {
				if r.Attempt.Phase != "requesting" {
					t.Fatal("dispatch before journal")
				}
				return json.Marshal(map[string]any{"status": "pending", "space": p.Space, "request_id": "private-request", "url": p.URL})
			}
			if id != "private-request" || r.Attempt.Phase != "filling" {
				t.Fatal("fill before journal")
			}
			return json.Marshal(map[string]any{"status": "filled", "space": p.Space, "origin": "http://127.0.0.1:7320", "session": p.Session, "target_id": p.TargetID, "tab_id": p.TabID, "submitted": true})
		})
	}
	return s, c, &calls
}
func loginArgs() map[string]any {
	return map[string]any{"account_id": "a", "run_id": "run-login", "expected_revision": 1}
}

func TestSiteLoginPublicContractPersistsAndFences(t *testing.T) {
	s, c, calls := siteLoginFixture(t)
	r, e := s.Call(context.Background(), "owner", "auth.login.request", loginArgs())
	if e != nil {
		t.Fatal(e)
	}
	v := r.(SiteLoginView)
	if v.Phase != "awaiting-approval" || *calls != 1 {
		t.Fatal(v)
	}
	public, _ := json.Marshal(v)
	if strings.Contains(string(public), "private-") {
		t.Fatal("private binding leaked")
	}
	if _, e = s.Call(context.Background(), "owner", "auth.login.request", loginArgs()); e == nil || *calls != 1 {
		t.Fatal("duplicate request")
	}
	a := s.state.Accounts["a"]
	env := s.state.Environments[a.EnvironmentID]
	if _, e = s.actionFor(context.Background(), "a", env, map[string]any{"run_id": "run-login", "tool": "browser_navigate", "arguments": map[string]any{"url": a.SignInURL}}, "operator"); e == nil {
		t.Fatal("pending approval allowed mutation")
	}
	if _, e = s.handoff(context.Background(), a, env, "run-login"); e == nil {
		t.Fatal("pending approval allowed handoff")
	}
	args := loginArgs()
	args["attempt_id"] = v.ID
	args["approved_in_cua"] = true
	r, e = s.Call(context.Background(), "owner", "auth.login.continue", args)
	if e != nil {
		t.Fatal(e)
	}
	v = r.(SiteLoginView)
	if v.Phase != "filled-unverified" || v.IdentityVerified || !v.Submitted || *calls != 2 {
		t.Fatal(v)
	}
	if _, ok := s.state.Sessions["a"]; ok {
		t.Fatal("fill established session without identity")
	}
	if _, e = s.actionFor(context.Background(), "a", env, map[string]any{"run_id": "run-login", "tool": "browser_navigate"}, ""); e == nil {
		t.Fatal("unverified fill returned agent control")
	}
	if c.SiteLogin == nil {
		t.Fatal("capture reservation cleared before identity")
	}
	if _, e = s.Call(context.Background(), "owner", "auth.login.continue", args); e == nil || *calls != 2 {
		t.Fatal("replayed fill")
	}
}

func TestSiteLoginAdmissionAndStaleAcknowledgement(t *testing.T) {
	s, c, calls := siteLoginFixture(t)
	for _, op := range []string{"auth.login.request", "auth.login.continue", "auth.login.get"} {
		if !ownerOperation(op) {
			t.Fatal("delegable login")
		}
		if _, e := s.Call(context.Background(), "agent", op, loginArgs()); e == nil {
			t.Fatal("agent used login")
		}
	}
	for _, key := range []string{"url", "session", "request_id", "username", "home"} {
		args := loginArgs()
		args[key] = "override"
		if _, e := s.Call(context.Background(), "owner", "auth.login.request", args); e == nil {
			t.Fatal(key)
		}
	}
	for _, rev := range []any{nil, 0, 2, 1.5, "1"} {
		args := loginArgs()
		args["expected_revision"] = rev
		if _, e := s.Call(context.Background(), "owner", "auth.login.request", args); e == nil {
			t.Fatal("bad revision")
		}
	}
	c.WorkflowOwner = "running-job"
	if _, e := s.Call(context.Background(), "owner", "auth.login.request", loginArgs()); e == nil {
		t.Fatal("running workflow bypass")
	}
	c.WorkflowOwner = ""
	c.TaskID = "task"
	s.state.Tasks["task"] = Task{State: "running"}
	if _, e := s.Call(context.Background(), "owner", "auth.login.request", loginArgs()); e == nil {
		t.Fatal("running task bypass")
	}
	c.TaskID = ""
	r, e := s.Call(context.Background(), "owner", "auth.login.request", loginArgs())
	if e != nil {
		t.Fatal(e)
	}
	args := loginArgs()
	args["attempt_id"] = r.(SiteLoginView).ID
	args["approved_in_cua"] = false
	if _, e = s.Call(context.Background(), "owner", "auth.login.continue", args); e == nil {
		t.Fatal("missing acknowledgement")
	}
	args["approved_in_cua"] = true
	args["attempt_id"] = "stale"
	if _, e = s.Call(context.Background(), "owner", "auth.login.continue", args); e == nil || *calls != 1 {
		t.Fatal("stale acknowledgement dispatched")
	}
	if _, e = s.Call(context.Background(), "owner", "auth.login.get", map[string]any{"account_id": "b", "run_id": "run-login"}); e == nil {
		t.Fatal("cross-account history")
	}
}

func TestSiteLoginPersistenceFailureAndRestart(t *testing.T) {
	s, c, calls := siteLoginFixture(t)
	root := s.root
	s.root = filepath.Join(root, "absent")
	_, err := s.Call(context.Background(), "owner", "auth.login.request", loginArgs())
	s.root = root
	if err == nil || *calls != 0 || c.SiteLogin.View().Phase != "uncertain" || s.state.SiteLogins["run-login"].Attempt.FailureReason != "journal_failed" {
		t.Fatal("failed journal dispatched")
	}
	if _, e := s.Call(context.Background(), "owner", "auth.login.request", loginArgs()); e == nil {
		t.Fatal("uncertain attempt repeated")
	}
	// Exercise the actual service loader over a durable pending record. This is
	// restart-state coverage, not a live broker or process-kill experiment.
	r := s.state.SiteLogins["run-login"]
	r.Attempt.Phase = "awaiting-approval"
	s.state.SiteLogins["run-login"] = r
	if e := s.save(); e != nil {
		t.Fatal(e)
	}
	delete(s.captures, "run-login")
	if e := s.Close(); e != nil {
		t.Fatal(e)
	}
	reopened, e := New(root, "missing-go", "missing-cua")
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	value, e := reopened.Call(context.Background(), "owner", "auth.login.get", map[string]any{"account_id": "a", "run_id": "run-login"})
	if e != nil || value.(SiteLoginView).Phase != "interrupted" || value.(SiteLoginView).Available {
		t.Fatal(value, e)
	}
	if _, e = reopened.Call(context.Background(), "owner", "auth.login.continue", map[string]any{"account_id": "a", "run_id": "run-login", "expected_revision": 1, "attempt_id": r.ID, "approved_in_cua": true}); e == nil {
		t.Fatal("restart reused approval")
	}
}

func TestSiteLoginFailureReasonPersistsWithoutRawProviderData(t *testing.T) {
	s, c, _ := siteLoginFixture(t)
	calls := 0
	s.siteLoginFactory = func(_ *cua.Browser, a Account, journal func(keyvault.LoginAttempt) error) (siteLoginSession, error) {
		plan := keyvault.LoginPlan{Provider: keyvault.Config{Binary: "/private-provider", Home: "/private-home"}, Account: a.ID, Revision: "1", URL: a.SignInURL, Actor: "owner", Space: "private-space", Session: "private-session", TargetID: "private-target", TabID: "private-tab"}
		return keyvault.NewLogin(plan, journal, func(context.Context) keyvault.Report { return keyvault.Report{RequestsReady: true} }, func(_ context.Context, p keyvault.LoginPlan, request string) ([]byte, error) {
			calls++
			if request == "" {
				return json.Marshal(map[string]any{"status": "pending", "space": p.Space, "request_id": "private-request", "url": p.URL})
			}
			return nil, keyvault.LoginProviderRefused
		})
	}
	ctx := context.Background()
	r, err := s.Call(ctx, "owner", "auth.login.request", loginArgs())
	if err != nil {
		t.Fatal(err)
	}
	started := r.(SiteLoginView).StartedAt
	if started == nil || !strings.Contains(r.(SiteLoginView).Instruction, "expire") {
		t.Fatal(r)
	}
	args := loginArgs()
	args["attempt_id"] = r.(SiteLoginView).ID
	args["approved_in_cua"] = true
	if _, err = s.Call(ctx, "owner", "auth.login.continue", args); err == nil {
		t.Fatal("refusal accepted")
	}
	get := map[string]any{"account_id": "a", "run_id": "run-login"}
	r, err = s.Call(ctx, "owner", "auth.login.get", get)
	v := r.(SiteLoginView)
	if err != nil || v.Phase != "uncertain" || v.FailureReason != "provider_refused" || !v.StartedAt.Equal(*started) || v.IdentityVerified {
		t.Fatal(v, err)
	}
	raw, _ := json.Marshal(v)
	if strings.Contains(string(raw), "private-") {
		t.Fatal("private provider data leaked")
	}
	if _, err = s.Call(ctx, "owner", "auth.login.continue", args); err == nil || calls != 2 {
		t.Fatal("failure replayed")
	}
	root := s.root
	delete(s.captures, c.Scope.RunID)
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := New(root, "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	r, err = reopened.Call(ctx, "owner", "auth.login.get", get)
	v = r.(SiteLoginView)
	if err != nil || v.Available || v.FailureReason != "provider_refused" || v.Phase != "uncertain" || !v.StartedAt.Equal(*started) {
		t.Fatal("failure history changed", v, err)
	}
	if _, err = reopened.Call(ctx, "owner", "auth.login.continue", args); err == nil {
		t.Fatal("restart replayed failure")
	}
	for _, reason := range []string{"", "private-secret"} {
		projected := siteLoginView(SiteLoginRecord{Attempt: keyvault.LoginAttempt{Phase: "uncertain", FailureReason: reason}})
		if projected.FailureReason != "outcome_unknown" {
			t.Fatal("legacy or unknown reason leaked", projected)
		}
	}
}
