package keyvault

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
)

func loginPlan() LoginPlan {
	return LoginPlan{Provider: Config{Binary: "/configured/cua", Home: "/private/home"}, Account: "account", Revision: "revision", URL: "https://example.test/login", Actor: "owner", Space: "direct:127.0.0.1:9876", Session: "owned-session", TargetID: "owned-target", TabID: "owned-tab"}
}
func loginResult(status string) map[string]any {
	p := loginPlan()
	if status == "pending" {
		return map[string]any{"status": status, "space": p.Space, "request_id": "private-request-id", "url": p.URL}
	}
	return map[string]any{"status": "filled", "space": p.Space, "origin": "https://example.test", "session": p.Session, "target_id": p.TargetID, "tab_id": p.TabID, "submitted": true, "username_hint": "private-hint", "page_url": "https://example.test/?private=marker", "unknown_secret": "private-secret"}
}
func readyLogin(context.Context) Report { return Report{RequestsReady: true} }

func TestLoginDurableBindingAndIdentitySeparation(t *testing.T) {
	var records []LoginAttempt
	var calls int
	l, err := NewLogin(loginPlan(), func(a LoginAttempt) error { records = append(records, a); return nil }, readyLogin, func(_ context.Context, p LoginPlan, id string) ([]byte, error) {
		calls++
		if p != loginPlan() {
			t.Fatal("immutable plan changed")
		}
		if calls == 1 {
			if records[len(records)-1].Phase != "requesting" || id != "" {
				t.Fatal("request before journal")
			}
			return json.Marshal(loginResult("pending"))
		}
		if records[len(records)-1].Phase != "filling" || id != "private-request-id" {
			t.Fatal("fill not bound to journaled request")
		}
		return json.Marshal(loginResult("filled"))
	})
	if err != nil {
		t.Fatal(err)
	}
	if v, e := l.Begin(context.Background()); e != nil || v.Phase != "awaiting-approval" || calls != 1 {
		t.Fatal(v, e, calls)
	}
	if _, e := l.Begin(context.Background()); e == nil || calls != 1 {
		t.Fatal("duplicate request")
	}
	v, e := l.ContinueAfterUserApproval(context.Background())
	if e != nil || v.Phase != "filled-unverified" || !v.Submitted || v.IdentityVerified {
		t.Fatal(v, e)
	}
	if _, e = l.ContinueAfterUserApproval(context.Background()); e == nil || calls != 2 {
		t.Fatal("replayed fill")
	}
	public, _ := json.Marshal(v)
	if strings.Contains(string(public), "private") || strings.Contains(string(public), "owned-") || strings.Contains(string(public), "example.test") {
		t.Fatal("private result leaked")
	}
	if len(records) != 4 {
		t.Fatal(records)
	}
}

func TestLoginPersistenceAndTransportFailuresNeverReplay(t *testing.T) {
	for _, failure := range []string{"before-request", "after-request", "before-fill", "after-fill", "lost-request", "lost-fill", "denied"} {
		t.Run(failure, func(t *testing.T) {
			calls, saves := 0, 0
			l, _ := NewLogin(loginPlan(), func(a LoginAttempt) error {
				saves++
				if (failure == "before-request" && saves == 1) || (failure == "after-request" && saves == 2) || (failure == "before-fill" && saves == 3) || (failure == "after-fill" && saves == 4) {
					return errors.New("private persistence error")
				}
				return nil
			}, readyLogin, func(_ context.Context, _ LoginPlan, id string) ([]byte, error) {
				calls++
				if (failure == "lost-request" && id == "") || (failure == "lost-fill" && id != "") || (failure == "denied" && id != "") {
					return nil, errors.New("private provider error")
				}
				if id == "" {
					return json.Marshal(loginResult("pending"))
				}
				return json.Marshal(loginResult("filled"))
			})
			_, e := l.Begin(context.Background())
			if e == nil {
				_, e = l.ContinueAfterUserApproval(context.Background())
			}
			if e == nil || strings.Contains(e.Error(), "private") || l.View().Phase != "uncertain" {
				t.Fatal(l.View(), e)
			}
			want := string(LoginTransportUnavailable)
			if strings.HasPrefix(failure, "before-") || strings.HasPrefix(failure, "after-") {
				want = string(LoginJournalFailed)
			}
			if l.View().FailureReason != want {
				t.Fatal("failure boundary lost", l.View())
			}
			before := calls
			if _, e = l.Begin(context.Background()); e == nil {
				t.Fatal("repeated request")
			}
			if _, e = l.ContinueAfterUserApproval(context.Background()); e == nil {
				t.Fatal("repeated fill")
			}
			if before != calls || (failure == "before-request" && calls != 0) || (failure == "before-fill" && calls != 1) {
				t.Fatal("journal did not fence transport")
			}
		})
	}
}

func TestLoginFailureReasonsAndStableStartTime(t *testing.T) {
	for _, tc := range []struct {
		name    string
		failure error
		body    string
		want    string
	}{
		{"refusal", LoginProviderRefused, "", "provider_refused"},
		{"transport", errors.New("private upstream credentials"), "", "transport_unavailable"},
		{"unknown typed error", LoginFailure("private data"), "", "outcome_unknown"},
		{"invalid", nil, `{"status":`, "response_invalid"},
		{"duplicate binding", nil, `{"space":"wrong","space":"direct:127.0.0.1:9876"}`, "response_invalid"},
		{"binding", nil, `{"status":"filled","space":"wrong"}`, "binding_mismatch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			var durable LoginAttempt
			l, err := NewLogin(loginPlan(), func(a LoginAttempt) error { durable = a; return nil }, readyLogin, func(_ context.Context, _ LoginPlan, id string) ([]byte, error) {
				calls++
				if id == "" {
					return json.Marshal(loginResult("pending"))
				}
				return []byte(tc.body), tc.failure
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err = l.Begin(context.Background()); err != nil {
				t.Fatal(err)
			}
			started := l.View().StartedAt
			if started == nil || started.IsZero() || !durable.StartedAt.Equal(*started) {
				t.Fatal("missing attempt start")
			}
			view, err := l.ContinueAfterUserApproval(context.Background())
			if err == nil || view.FailureReason != tc.want || durable.FailureReason != tc.want || view.Phase != "uncertain" || !view.StartedAt.Equal(*started) {
				t.Fatal(view, err)
			}
			if _, err = l.ContinueAfterUserApproval(context.Background()); err == nil || calls != 2 {
				t.Fatal("failure replayed")
			}
			raw, _ := json.Marshal(view)
			if strings.Contains(string(raw), "private") || strings.Contains(err.Error(), "private") {
				t.Fatal("raw failure leaked")
			}
		})
	}
}

func TestLoginRejectsMisdirectedAndMalformedResults(t *testing.T) {
	for _, key := range []string{"space", "origin", "session", "target_id", "tab_id", "submitted", "status", "oversized", "json"} {
		t.Run(key, func(t *testing.T) {
			l, _ := NewLogin(loginPlan(), func(LoginAttempt) error { return nil }, readyLogin, func(_ context.Context, _ LoginPlan, id string) ([]byte, error) {
				if id == "" {
					return json.Marshal(loginResult("pending"))
				}
				if key == "oversized" {
					return []byte(strings.Repeat(" ", 16385)), nil
				}
				if key == "json" {
					return []byte(`{} {}`), nil
				}
				r := loginResult("filled")
				r[key] = "foreign"
				return json.Marshal(r)
			})
			if _, e := l.Begin(context.Background()); e != nil {
				t.Fatal(e)
			}
			if v, e := l.ContinueAfterUserApproval(context.Background()); e == nil || v.Phase != "uncertain" || v.IdentityVerified {
				t.Fatal(v, e)
			}
		})
	}
	for _, key := range []string{"space", "url", "request_id", "status"} {
		t.Run("pending-"+key, func(t *testing.T) {
			l, _ := NewLogin(loginPlan(), func(LoginAttempt) error { return nil }, readyLogin, func(_ context.Context, _ LoginPlan, id string) ([]byte, error) {
				r := loginResult("pending")
				if id != "" {
					r[key] = "substituted"
				}
				return json.Marshal(r)
			})
			if _, e := l.Begin(context.Background()); e != nil {
				t.Fatal(e)
			}
			if v, e := l.ContinueAfterUserApproval(context.Background()); e == nil || v.Phase != "uncertain" {
				t.Fatal(v, e)
			}
		})
	}
}

func TestLoginReadinessCancellationAndConcurrentStart(t *testing.T) {
	calls, saves := 0, 0
	ready := false
	l, _ := NewLogin(loginPlan(), func(LoginAttempt) error { saves++; return nil }, func(context.Context) Report { return Report{RequestsReady: ready} }, func(context.Context, LoginPlan, string) ([]byte, error) {
		calls++
		return json.Marshal(loginResult("pending"))
	})
	if _, e := l.Begin(context.Background()); e == nil || calls != 0 || saves != 0 {
		t.Fatal("not-ready provider dispatched")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	ready = true
	if _, e := l.Begin(ctx); e == nil || calls != 0 || saves != 0 {
		t.Fatal("canceled request dispatched")
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() { defer wg.Done(); _, _ = l.Begin(context.Background()) }()
	}
	wg.Wait()
	if calls != 1 || saves != 2 {
		t.Fatal("concurrent start replay", calls, saves)
	}
	for _, phase := range []string{"new", "requesting", "awaiting-approval", "filling"} {
		if a := InterruptLogin(LoginAttempt{Plan: loginPlan(), Phase: phase, RequestID: "pending"}); a.Phase != "interrupted" || a.RequestID != "pending" {
			t.Fatal("recovery did not fence history")
		}
	}
}

func TestLoginRejectsUnboundAndInsecurePlans(t *testing.T) {
	for _, raw := range []string{"http://example.test/login", "file:///tmp/login", "https://user:pass@example.test/", "https://example.test/#secret", " https://example.test/"} {
		p := loginPlan()
		p.URL = raw
		if _, e := NewLogin(p, func(LoginAttempt) error { return nil }, readyLogin, func(context.Context, LoginPlan, string) ([]byte, error) { return nil, nil }); e == nil {
			t.Fatal("unsafe URL accepted")
		}
	}
	p := loginPlan()
	p.TabID = ""
	if _, e := NewLogin(p, func(LoginAttempt) error { return nil }, readyLogin, func(context.Context, LoginPlan, string) ([]byte, error) { return nil, nil }); e == nil {
		t.Fatal("missing exact tab")
	}
}
