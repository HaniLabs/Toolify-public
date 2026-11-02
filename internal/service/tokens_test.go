package service

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func tokenRequest(t *testing.T, h http.Handler, token, op string, args map[string]any) (int, []byte) {
	t.Helper()
	raw, _ := json.Marshal(Request{op, args})
	r := httptest.NewRequest("POST", "/v1/call", bytes.NewReader(raw))
	r.Host = "127.0.0.1:7317"
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code, w.Body.Bytes()
}
func TestManagedTokenLifecycleAndSecretBoundary(t *testing.T) {
	s, root := accountFixture(t)
	ctx := context.Background()
	issue := func(principal string) (string, TokenSummary) {
		t.Helper()
		v, e := s.Call(ctx, "owner", "principal.token.create", map[string]any{"principal": principal, "label": "test device"})
		if e != nil {
			t.Fatal(e)
		}
		result := v.(map[string]any)
		return result["token"].(string), result["metadata"].(TokenSummary)
	}
	token, summary := issue("new-agent")
	other, otherSummary := issue("new-agent")
	if token == other || summary.ID == otherSummary.ID || len(token) != 101 {
		t.Fatal("token generation")
	}
	h := s.Handler(map[string]string{"owner-test": "owner", token: "owner"}) // reserved namespace must not bypass revocation
	if status, _ := tokenRequest(t, h, token, "account.get", map[string]any{"account_id": "a"}); status != 422 {
		t.Fatal("issuance granted account access", status)
	}
	if status, _ := tokenRequest(t, h, token, "principal.token.list", nil); status != 422 {
		t.Fatal("principal gained owner authority")
	}
	if _, err := s.Call(ctx, "owner", "account.access", map[string]any{"account_id": "a", "principals": []string{"new-agent"}, "grants": map[string][]string{"new-agent": {"account.get"}}}); err != nil {
		t.Fatal(err)
	}
	if status, _ := tokenRequest(t, h, token, "account.get", map[string]any{"account_id": "a"}); status != 200 {
		t.Fatal("explicit grant ineffective", status)
	}
	if status, _ := tokenRequest(t, h, token, "account.get", map[string]any{"account_id": "b"}); status != 422 {
		t.Fatal("cross-account access", status)
	}
	page, err := s.Call(ctx, "owner", "principal.token.list", nil)
	if err != nil {
		t.Fatal(err)
	}
	serialized, _ := json.Marshal(page)
	if bytes.Contains(serialized, []byte(token)) || bytes.Contains(serialized, []byte("digest")) {
		t.Fatal("metadata leaked secret/digest")
	}
	for _, name := range []string{"state.json", "audit.jsonl"} {
		raw, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(raw, []byte(token)) || bytes.Contains(raw, []byte(strings.Split(token, "_")[2])) {
			t.Fatal("plaintext token persisted", name)
		}
	}
	// Expiry is enforced on every authentication, without a background sweep.
	s.mu.Lock()
	record := s.state.PrincipalTokens[otherSummary.ID]
	record.Created = time.Now().Add(-2 * time.Hour)
	record.Expires = time.Now().Add(-time.Hour)
	s.state.PrincipalTokens[otherSummary.ID] = record
	err = s.save()
	s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if status, _ := tokenRequest(t, h, other, "account.get", map[string]any{"account_id": "a"}); status != 401 {
		t.Fatal("expired token accepted")
	}
	for i := 0; i < 2; i++ {
		if _, err = s.Call(ctx, "owner", "principal.token.revoke", map[string]any{"token_id": summary.ID}); err != nil {
			t.Fatal(err)
		}
	}
	if status, _ := tokenRequest(t, h, token, "capabilities", nil); status != 401 {
		t.Fatal("revoked token or legacy fallback accepted", status)
	}
	third, _ := issue("new-agent")
	if status, _ := tokenRequest(t, h, third, "account.get", map[string]any{"account_id": "a"}); status != 200 {
		t.Fatal("revocation affected another token")
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := New(root, "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	h = reopened.Handler(nil)
	for _, retired := range []string{token, other} {
		if status, _ := tokenRequest(t, h, retired, "capabilities", nil); status != 401 {
			t.Fatal("retired token revived")
		}
	}
	if status, _ := tokenRequest(t, h, third, "account.get", map[string]any{"account_id": "a"}); status != 200 {
		t.Fatal("active token lost on restart", status)
	}
}
func TestTokenOwnerBoundaryValidationAndPersistenceFailure(t *testing.T) {
	s, root := accountFixture(t)
	ctx := context.Background()
	for _, op := range []string{"principal.token.create", "principal.token.list", "principal.token.revoke"} {
		if _, err := s.Call(ctx, "agent", op, map[string]any{"principal": "agent", "token_id": "fake"}); err == nil {
			t.Fatal("non-owner token administration", op)
		}
		if validateAccess(Account{Principals: []string{"agent"}, Grants: map[string][]string{"agent": {op}}}) == nil {
			t.Fatal("token administration delegated")
		}
	}
	for _, args := range []map[string]any{{"principal": "owner"}, {"principal": "bad id"}, {"principal": "agent", "expires_in_seconds": nil}, {"principal": "agent", "expires_in_seconds": 0}, {"principal": "agent", "expires_in_seconds": maxTokenLifetime + 1}, {"principal": "agent", "expires_in_seconds": 1.5}, {"principal": "agent", "label": strings.Repeat("x", 257)}, {"principal": "agent", "secret": "caller-chosen"}} {
		if _, err := s.Call(ctx, "owner", "principal.token.create", args); err == nil {
			t.Fatal("invalid token configuration", args)
		}
	}
	path := filepath.Join(root, "state.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	defer func() { os.Remove(path); os.WriteFile(path, raw, 0600) }()
	if _, err = s.Call(ctx, "owner", "principal.token.create", map[string]any{"principal": "agent"}); err == nil {
		t.Fatal("failed issuance reported success")
	}
	if len(s.state.PrincipalTokens) != 0 {
		t.Fatal("failed issuance published token")
	}
}
func TestTokenExpiryPaginationAndMalformedBearer(t *testing.T) {
	s, _ := accountFixture(t)
	ctx := context.Background()
	var token string
	for i := 0; i < 3; i++ {
		v, err := s.Call(ctx, "owner", "principal.token.create", map[string]any{"principal": "agent", "expires_in_seconds": 1})
		if err != nil {
			t.Fatal(err)
		}
		token = v.(map[string]any)["token"].(string)
	}
	p, err := s.Call(ctx, "owner", "principal.token.list", map[string]any{"limit": 2})
	if err != nil {
		t.Fatal(err)
	}
	page := p.(Page)
	if len(page.Items) != 2 || page.Next == "" {
		t.Fatal(page)
	}
	p, err = s.Call(ctx, "owner", "principal.token.list", map[string]any{"limit": 2, "after": page.Next})
	if err != nil || len(p.(Page).Items) != 1 {
		t.Fatal("pagination", p, err)
	}
	h := s.Handler(map[string]string{"legacy": "owner"})
	for _, bad := range []string{"wfp_", "wfp_fake_fake", token + "x", ""} {
		if status, _ := tokenRequest(t, h, bad, "capabilities", nil); status != 401 {
			t.Fatal("bad bearer accepted")
		}
	}
	r := httptest.NewRequest("POST", "/v1/call", strings.NewReader(`{"operation":"capabilities"}`))
	r.Host = "127.0.0.1:7317"
	r.Header.Set("Authorization", "legacy")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatal("non-bearer header accepted")
	}
	time.Sleep(1100 * time.Millisecond)
	if status, _ := tokenRequest(t, h, token, "capabilities", nil); status != 401 {
		t.Fatal("elapsed expiry accepted")
	}
}

func TestTokenCapacityRetainsActiveCredentials(t *testing.T) {
	s, _ := accountFixture(t)
	ctx := context.Background()
	result, err := s.Call(ctx, "owner", "principal.token.create", map[string]any{"principal": "agent"})
	if err != nil {
		t.Fatal(err)
	}
	token := result.(map[string]any)["token"].(string)
	summary := result.(map[string]any)["metadata"].(TokenSummary)
	template := s.state.PrincipalTokens[summary.ID]
	for i := 0; len(s.state.PrincipalTokens) < 4096; i++ {
		record := template
		record.ID = fmt.Sprintf("%032x", i)
		s.state.PrincipalTokens[record.ID] = record
	}
	if _, err = s.Call(ctx, "owner", "principal.token.create", map[string]any{"principal": "agent"}); err == nil {
		t.Fatal("active capacity exceeded")
	}
	retired := s.state.PrincipalTokens[fmt.Sprintf("%032x", 0)]
	now := time.Now().UTC()
	retired.Revoked = &now
	s.state.PrincipalTokens[retired.ID] = retired
	if _, err = s.Call(ctx, "owner", "principal.token.create", map[string]any{"principal": "agent"}); err != nil {
		t.Fatal(err)
	}
	if len(s.state.PrincipalTokens) != 4096 {
		t.Fatal("unexpected record count")
	}
	if _, exists := s.state.PrincipalTokens[retired.ID]; exists {
		t.Fatal("retired record not reclaimed")
	}
	if status, _ := tokenRequest(t, s.Handler(nil), token, "capabilities", nil); status != 200 {
		t.Fatal("capacity reclamation evicted active token")
	}
}

func TestManagedTokenInvalidStateRefusesStartup(t *testing.T) {
	s, root := accountFixture(t)
	if _, err := s.Call(context.Background(), "owner", "principal.token.create", map[string]any{"principal": "agent"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "state.json")
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var state State
	if err = json.Unmarshal(original, &state); err != nil {
		t.Fatal(err)
	}
	for id, record := range state.PrincipalTokens {
		record.Principal = "owner"
		state.PrincipalTokens[id] = record
	}
	raw, _ := json.Marshal(state)
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if opened, err := New(root, "missing-go", "missing-cua"); err == nil {
		opened.Close()
		t.Fatal("persisted owner token accepted")
	}
	if err = os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	opened, err := New(root, "missing-go", "missing-cua")
	if err != nil {
		t.Fatal("failed startup retained state lock", err)
	}
	opened.Close()
}
