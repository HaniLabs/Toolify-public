package service

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/gorilla/websocket"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/broker"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/collector"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

func scopedTestPolicy(origin string) (Account, Environment) {
	u, _ := url.Parse(origin)
	env := Environment{ID: "env", Kind: "browser", Origins: []string{origin}, HTTPRules: []broker.Rule{{ID: "read", URL: origin + "/api/catalog", Method: "GET", Network: "loopback", ReadOnly: true, Auth: true, MaxCalls: 1, MaxResponseBytes: 1024}}}
	a := Account{ID: "a", EnvironmentID: env.ID, Revision: 1, State: "active", CredentialMode: scopedCookieMode, ExpectedIdentity: "alice", IdentityURL: origin + "/identity", CookiePolicy: &BrowserCookiePolicy{Cookies: []CookieSelector{{Name: "sid", Domain: u.Hostname(), Path: "/"}, {Name: "sid", Domain: u.Hostname(), Path: "/api"}}, IdentityClaim: []string{"user", "id"}, LifetimeSeconds: 600}}
	return a, env
}

// Synthetic CDP replies exercise persistence failure, not browser acquisition.
// The identity request still uses the real bounded local HTTP transport.
func TestScopedHandoffFailedCommitAndRevisionRaceDoNotPublish(t *testing.T) {
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"user":{"id":"alice"}}`) }))
	defer provider.Close()
	a, env := scopedTestPolicy(provider.URL)
	upgrader := websocket.Upgrader{}
	cdp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			var request struct {
				ID     int
				Method string
			}
			if conn.ReadJSON(&request) != nil {
				return
			}
			var result any = map[string]any{}
			switch request.Method {
			case "Target.getTargetInfo":
				result = map[string]any{"targetInfo": map[string]any{"targetId": "fixture-page", "type": "page"}}
			case "Network.getCookies":
				json.Unmarshal(cookieResponse(a, time.Now().Add(time.Minute)), &result)
			}
			if conn.WriteJSON(map[string]any{"id": request.ID, "result": result}) != nil {
				return
			}
		}
	}))
	defer cdp.Close()
	root := t.TempDir()
	s, err := New(root, "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	observer := &collector.CDP{Endpoint: strings.Replace(cdp.URL, "http:", "ws:", 1), Store: s.Evidence, Scope: collector.Scope{RunID: "handoff", AccountID: a.ID, EnvironmentID: env.ID}, Modules: []string{"cdp-network"}, Origins: env.Origins}
	if err = observer.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer observer.Stop()
	c := &Capture{Observer: observer, Scope: observer.Scope, ctx: context.Background()}
	s.state.Accounts[a.ID] = a
	s.state.Environments[env.ID] = env
	s.captures["handoff"] = c
	defer func() { delete(s.captures, "handoff") }()
	s.state.Captures["handoff"] = CaptureRecord{RunID: "handoff", AccountID: a.ID, EnvironmentID: env.ID, State: "running"}
	old := SessionRef{Kind: scopedCookieMode, Artifact: "previous-reference"}
	s.state.Sessions[a.ID] = old
	if err = s.save(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "state.json")
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err = s.handoffMaterial(context.Background(), a, env, "handoff"); err == nil || !strings.Contains(err.Error(), "persistence") {
		t.Fatal("failed state write accepted", err)
	}
	if s.state.Sessions[a.ID] != old {
		t.Fatal("failed commit changed live reference")
	}
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	changed := a
	changed.Revision++
	s.state.Accounts[a.ID] = changed
	if _, err = s.handoffMaterial(context.Background(), a, env, "handoff"); err == nil || !strings.Contains(err.Error(), "authority changed") {
		t.Fatal("stale admission installed", err)
	}
	if s.state.Sessions[a.ID] != old {
		t.Fatal("stale handoff changed live reference")
	}
}
func cookieResponse(a Account, expiry time.Time) []byte {
	cookies := []map[string]any{}
	for i, c := range a.CookiePolicy.Cookies {
		cookies = append(cookies, map[string]any{"name": c.Name, "value": fmt.Sprintf("private-cookie-%d", i), "domain": c.Domain, "path": c.Path, "expires": float64(expiry.UnixMilli()) / 1000, "secure": strings.HasPrefix(a.IdentityURL, "https:")})
	}
	cookies = append(cookies, map[string]any{"name": "unselected", "value": "never-transfer", "domain": a.CookiePolicy.Cookies[0].Domain, "path": "/"})
	raw, _ := json.Marshal(map[string]any{"cookies": cookies})
	return raw
}

func TestScopedCookiePolicyAndSelection(t *testing.T) {
	a, env := scopedTestPolicy("http://127.0.0.1:7320")
	now := time.Now().UTC()
	expiry := now.Add(20 * time.Second).Truncate(time.Millisecond)
	raw := cookieResponse(a, expiry)
	m, err := selectScopedCookies(a, env, raw, now)
	if err != nil || len(m.Cookies) != 2 || !m.Expires.Equal(expiry) || m.Cookie != "" || m.AccountRevision != 1 || m.PolicySHA256 == "" {
		t.Fatal("metadata or lease lost", err)
	}
	for _, mutation := range []string{"missing", "duplicate", "partitioned", "opaque", "expired", "invalid-value", "foreign-domain"} {
		var body map[string][]map[string]any
		json.Unmarshal(raw, &body)
		switch mutation {
		case "missing":
			body["cookies"] = body["cookies"][1:]
		case "duplicate":
			body["cookies"] = append(body["cookies"], body["cookies"][0])
		case "partitioned":
			body["cookies"][0]["partitionKey"] = map[string]any{"topLevelSite": "http://elsewhere.test"}
		case "opaque":
			body["cookies"][0]["partitionKeyOpaque"] = true
		case "expired":
			body["cookies"][0]["expires"] = float64(now.Add(-time.Second).Unix())
		case "invalid-value":
			body["cookies"][0]["value"] = "secret;injected=value"
		case "foreign-domain":
			body["cookies"][0]["domain"] = "elsewhere.test"
		}
		bad, _ := json.Marshal(body)
		if _, err = selectScopedCookies(a, env, bad, now); err == nil {
			t.Fatal("unsafe selection", mutation)
		}
	}
	for _, mutation := range []string{"no-policy", "wrong-mode", "long-lease", "empty-claim", "duplicate-selector", "unused-selector", "foreign-rule", "write-rule", "wrong-sign-in"} {
		bad, e := scopedTestPolicy("http://127.0.0.1:7320")
		switch mutation {
		case "no-policy":
			bad.CookiePolicy = nil
		case "wrong-mode":
			bad.CredentialMode = "bearer"
		case "long-lease":
			bad.CookiePolicy.LifetimeSeconds = 601
		case "empty-claim":
			bad.CookiePolicy.IdentityClaim = nil
		case "duplicate-selector":
			bad.CookiePolicy.Cookies = append(bad.CookiePolicy.Cookies, bad.CookiePolicy.Cookies[0])
		case "unused-selector":
			bad.CookiePolicy.Cookies[1].Path = "/unrelated"
		case "foreign-rule":
			e.HTTPRules[0].URL = "https://other.test/api"
		case "write-rule":
			e.HTTPRules[0].ReadOnly = false
		case "wrong-sign-in":
			bad.SignInURL = "https://other.test/login"
		}
		if _, _, err := scopedCookiePolicy(bad, e); err == nil {
			t.Fatal("unsafe policy", mutation)
		}
	}
	public, e := scopedTestPolicy("https://api.example.test")
	e.HTTPRules[0].Network = "public"
	if _, _, err := scopedCookiePolicy(public, e); err != nil {
		t.Fatal(err)
	}
	var body map[string][]map[string]any
	json.Unmarshal(cookieResponse(public, expiry), &body)
	body["cookies"][0]["secure"] = false
	insecure, _ := json.Marshal(body)
	if _, err := selectScopedCookies(public, e, insecure, now); err == nil {
		t.Fatal("public nonsecure cookie admitted")
	}
	for _, spec := range []workflow.Spec{{Mode: "http", Transport: "direct", ReadOnly: true, RequiresAuth: true}, {Mode: "hybrid", Transport: "hybrid", ReadOnly: true, RequiresAuth: true}, {Mode: "http", Transport: "broker", ReadOnly: false, RequiresAuth: true}} {
		if _, err := authorizedWorkflowRules(a, env, "owner", spec); err == nil {
			t.Fatal("unsupported workflow admitted")
		}
	}
}

func TestScopedCookieSessionBindingRestartAndIdentityChange(t *testing.T) {
	var changed atomic.Bool
	var hits atomic.Int32
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("Cookie") != "sid=private-cookie-0" {
			t.Error("wrong identity cookie scope")
		}
		identity := "alice"
		if changed.Load() {
			identity = "bob"
		}
		fmt.Fprintf(w, `{"user":{"id":%q}}`, identity)
	}))
	defer provider.Close()
	root := t.TempDir()
	s, err := New(root, "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { s.Close() }()
	a, env := scopedTestPolicy(provider.URL)
	for _, input := range []struct {
		op   string
		args any
	}{{"environment.put", env}, {"account.put", a}} {
		raw, _ := json.Marshal(input.args)
		var args map[string]any
		json.Unmarshal(raw, &args)
		if _, err = s.Call(context.Background(), "owner", input.op, args); err != nil {
			t.Fatal(err)
		}
	}
	a = s.state.Accounts["a"]
	m, err := selectScopedCookies(a, env, cookieResponse(a, time.Now().Add(time.Minute)), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	m.Identity = "alice"
	raw, _ := json.Marshal(m)
	event, err := s.Evidence.Append(evidence.Event{RunID: "test-auth", AccountID: "a", EnvironmentID: "env", Kind: "auth.handoff"}, raw)
	if err != nil {
		t.Fatal(err)
	}
	ref := SessionRef{Kind: scopedCookieMode, AccountRevision: a.Revision, PolicySHA256: m.PolicySHA256, RunID: "test-auth", Artifact: event.Artifact, Identity: "alice", Expires: m.Expires}
	s.state.Sessions["a"] = ref
	if err = s.save(); err != nil {
		t.Fatal(err)
	}
	if _, err = s.session(context.Background(), a); err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = New(root, "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.session(context.Background(), s.state.Accounts["a"]); err != nil {
		t.Fatal(err)
	}
	for _, mutation := range []string{"revision", "hash", "kind", "origin", "cookie-scope", "mixed"} {
		badRef, bad := ref, m
		bad.Cookies = append([]broker.Cookie(nil), m.Cookies...)
		switch mutation {
		case "revision":
			badRef.AccountRevision++
		case "hash":
			bad.PolicySHA256 = "wrong"
		case "kind":
			badRef.Kind = "bearer"
		case "origin":
			bad.Origin = "https://elsewhere.test"
		case "cookie-scope":
			bad.Cookies[1].Path = "/"
		case "mixed":
			bad.Cookie = "sid=other"
		}
		before := hits.Load()
		if _, err = s.scopedCookieSession(context.Background(), a, env, badRef, bad); err == nil || hits.Load() != before {
			t.Fatal("bad binding dispatched", mutation, err)
		}
	}
	changed.Store(true)
	if _, err = s.session(context.Background(), a); err == nil || !strings.Contains(err.Error(), "identity changed") {
		t.Fatal(err)
	}
	changed.Store(false)
	if _, err = s.Call(context.Background(), "owner", "account.access", map[string]any{"account_id": "a", "expected_revision": 1, "principals": []string{}}); err != nil {
		t.Fatal(err)
	}
	before := hits.Load()
	if _, err = s.session(context.Background(), s.state.Accounts["a"]); err == nil || hits.Load() != before {
		t.Fatal("old revision admitted", err)
	}
	status := s.credentialStatus(s.state.Accounts["a"]).(map[string]any)
	if status["state"] != "requires-new-handoff" {
		t.Fatal(status)
	}
}
