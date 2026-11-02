package service

import (
	"context"
	"testing"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

func TestAccountScopesAndProfileIsolation(t *testing.T) {
	s, e := New(t.TempDir(), "missing-go", "missing-cua")
	if e != nil {
		t.Fatal(e)
	}
	ctx := context.Background()
	call := func(op string, a map[string]any) {
		t.Helper()
		if _, e := s.Call(ctx, "owner", op, a); e != nil {
			t.Fatal(e)
		}
	}
	call("environment.put", map[string]any{"id": "env", "kind": "browser", "profile": "isolated", "origins": []string{"http://127.0.0.1:7320"}})
	call("account.put", map[string]any{"id": "a", "environment_id": "env", "principals": []string{"agent-a"}})
	if _, e = s.Call(ctx, "owner", "environment.put", map[string]any{"id": "env2", "kind": "browser", "profile": "isolated", "origins": []string{"http://127.0.0.1:7320"}}); e == nil {
		t.Fatal("shared profile admitted")
	}
	s.Evidence.Append(evidence.Event{RunID: "run", AccountID: "a", EnvironmentID: "env", Data: map[string]any{"private": "account-a"}}, nil)
	if _, e = s.Call(ctx, "agent-b", "evidence.search", map[string]any{"account_id": "a"}); e == nil {
		t.Fatal("scope bypass")
	}
	if _, e = s.Call(ctx, "agent-a", "evidence.search", map[string]any{"account_id": "a"}); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Call(ctx, "agent-a", "evidence.delete", map[string]any{"account_id": "a", "run_id": "run"}); e == nil {
		t.Fatal("agent deletion admitted")
	}
}
func TestFailedCaptureReleasesLease(t *testing.T) {
	s, _ := New(t.TempDir(), "missing-go", "missing-cua")
	a := Account{ID: "a", EnvironmentID: "env"}
	env := Environment{ID: "env", Kind: "browser"}
	if _, e := s.startCapture(a, env); e == nil {
		t.Fatal("missing Cua should fail")
	}
	if len(s.leases) != 0 {
		t.Fatal("failed start leaked lease")
	}
}
