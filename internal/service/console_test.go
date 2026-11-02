package service

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

func TestConsoleOriginBoundaryAndStaticAssets(t *testing.T) {
	s, _ := accountFixture(t)
	handler := s.Handler(map[string]string{"test-token": "owner"})
	request := func(method, path, host, origin string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(`{"operation":"account.list","arguments":{}}`))
		r.Host = host
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		r.Header.Set("Authorization", "Bearer test-token")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	for _, path := range []string{"/", "/console.js", "/console.css"} {
		w := request("GET", path, "127.0.0.1:7317", "")
		if w.Code != 200 || !strings.Contains(w.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal(path, w.Code, w.Header())
		}
	}
	for _, tc := range []struct{ host, origin string }{{"attacker.example:7317", ""}, {"127.0.0.1:7317", "https://attacker.example"}, {"127.0.0.1:7317", "null"}, {"127.0.0.1:7317", "http://127.0.0.1:9999"}} {
		if w := request("POST", "/v1/call", tc.host, tc.origin); w.Code != 403 {
			t.Fatal("origin/host accepted", tc, w.Code)
		}
	}
	if w := request("POST", "/v1/call", "127.0.0.1:7317", "http://127.0.0.1:7317"); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := request("GET", "/?token=not-supported", "127.0.0.1:7317", ""); w.Code != 400 {
		t.Fatal("query token entry accepted", w.Code)
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.Host = "localhost:7317"
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatal("locked shell needs no credential", w.Code)
	}
	r = httptest.NewRequest("POST", "/v1/call", nil)
	r.Host = "127.0.0.1:7317"
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatal("unauthenticated API", w.Code)
	}
}
func TestAccountAndWorkListingsAreScopedAndBounded(t *testing.T) {
	s, _ := accountFixture(t)
	ctx := context.Background()
	s.state.Accounts["b"] = Account{ID: "b", EnvironmentID: "env-b", State: "active", Principals: []string{"other"}}
	for _, id := range []string{"one", "two", "three"} {
		s.state.Tasks[id] = Task{ID: id, AccountID: "a", Description: "visible", State: "queued", Expected: json.RawMessage(`{"secret":"not-in-summary"}`)}
	}
	s.state.Tasks["outside"] = Task{ID: "outside", AccountID: "b", Description: "private"}
	result, err := s.Call(ctx, "agent", "account.list", map[string]any{"limit": 1})
	if err != nil {
		t.Fatal(err)
	}
	page := result.(Page)
	if len(page.Items) != 1 || page.Items[0].(AccountSummary).ID != "a" || page.Next != "" {
		t.Fatal(page)
	}
	if contains(page.Items[0].(AccountSummary).Operations, "account.disconnect") {
		t.Fatal("owner permission advertised to reader")
	}
	first, err := s.Call(ctx, "agent", "task.list", map[string]any{"account_id": "a", "limit": 2})
	if err != nil {
		t.Fatal(err)
	}
	page = first.(Page)
	if len(page.Items) != 2 || page.Next == "" {
		t.Fatal(page)
	}
	raw, _ := json.Marshal(page)
	if strings.Contains(string(raw), "not-in-summary") || strings.Contains(string(raw), "private") {
		t.Fatal("list leaked detail", string(raw))
	}
	second, err := s.Call(ctx, "agent", "task.list", map[string]any{"account_id": "a", "limit": 2, "after": page.Next})
	if err != nil || len(second.(Page).Items) != 1 || second.(Page).Next != "" {
		t.Fatal(second, err)
	}
	if _, err = s.Call(ctx, "agent", "task.list", map[string]any{"account_id": "b"}); err == nil {
		t.Fatal("cross-account list")
	}
	if _, err = s.Call(ctx, "owner", "task.list", map[string]any{"account_id": "a", "limit": 101}); err == nil {
		t.Fatal("unbounded list")
	}
	if _, err = s.Call(ctx, "owner", "account.access", map[string]any{"account_id": "a", "principals": []string{"agent"}, "grants": map[string][]string{"agent": {}}}); err != nil {
		t.Fatal(err)
	}
	result, err = s.Call(ctx, "agent", "account.list", map[string]any{})
	if err != nil || len(result.(Page).Items) != 0 {
		t.Fatal("revoked account enumerated", result, err)
	}
	if _, err = s.Call(ctx, "agent", "task.list", map[string]any{"account_id": "a"}); err == nil {
		t.Fatal("revoked list authority")
	}
}
func TestWorkflowListingDoesNotExposeSourceOrOtherAccounts(t *testing.T) {
	s, _ := accountFixture(t)
	ctx := context.Background()
	spec := workflow.Spec{Name: "listing", AccountID: "a", Mode: "http", ReadOnly: true, Source: "package main\n// private source sentinel\nfunc main(){}", Evidence: []string{"run/event"}, AllowedOrigins: []string{"http://127.0.0.1:7320"}, TimeoutSeconds: 1}
	for i := 0; i < 3; i++ {
		if _, err := s.Workflows.Create(spec); err != nil {
			t.Fatal(err)
		}
	}
	spec.AccountID = "b"
	spec.Name = "private-other-account"
	if _, err := s.Workflows.Create(spec); err != nil {
		t.Fatal(err)
	}
	result, err := s.Call(ctx, "agent", "workflow.list", map[string]any{"account_id": "a", "limit": 2})
	if err != nil {
		t.Fatal(err)
	}
	page := result.(Page)
	if len(page.Items) != 2 || page.Next == "" {
		t.Fatal(page)
	}
	raw, _ := json.Marshal(page)
	if strings.Contains(string(raw), "sentinel") || strings.Contains(string(raw), "private-other-account") || strings.Contains(string(raw), "source") {
		t.Fatal(string(raw))
	}
	result, err = s.Call(ctx, "agent", "workflow.list", map[string]any{"account_id": "a", "limit": 2, "after": page.Next})
	if err != nil || len(result.(Page).Items) != 1 {
		t.Fatal(result, err)
	}
}
