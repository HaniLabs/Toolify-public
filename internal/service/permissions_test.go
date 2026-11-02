package service

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/broker"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/interactive"
)

func TestPermissionCatalogOwnerBoundary(t *testing.T) {
	s, _ := accountFixture(t)
	owner, err := s.accountView("owner", "a")
	if err != nil {
		t.Fatal(err)
	}
	reader, err := s.accountView("agent", "a")
	if err != nil {
		t.Fatal(err)
	}
	if owner.PermissionCatalog == nil || reader.PermissionCatalog != nil {
		t.Fatal("catalog scope")
	}
	catalog := owner.PermissionCatalog
	for _, option := range catalog.Operations {
		if ownerOperation(option.ID) || option.ID == "capabilities" || option.ID == "account.list" || option.ID == "storage.key.status" {
			t.Fatal("non-account permission offered", option.ID)
		}
	}
	if contains(catalog.DefaultOperations, "evidence.artifact") || contains(catalog.DefaultOperations, "capture.action") || !contains(catalog.DefaultOperations, "account.get") {
		t.Fatal("unsafe scoped-read preset")
	}
	configured := permissionCatalog(Environment{HTTPRules: []broker.Rule{{ID: "lookup", Method: "GET", URL: "https://example.com/value"}}, NativeOperations: []string{batteryOperation}, InteractivePolicy: &interactive.Policy{}})
	if len(configured.HTTP) != 1 || configured.HTTP[0].ID != "lookup" || len(configured.Native) != 1 || len(configured.Interactive) != len(interactive.OperationIDs) {
		t.Fatal("missing configured operations")
	}
	for _, tool := range Tools() {
		if contains([]string{"account.access", "account.revoke", "account.disconnect", "account.reconnect", "account.session.clear"}, tool.Operation) {
			if _, ok := tool.InputSchema["properties"].(map[string]any)["expected_revision"]; !ok {
				t.Fatal("missing revision schema", tool.Operation)
			}
		}
	}
}

func TestAccountRevisionGuardPreventsStaleCancellation(t *testing.T) {
	s, _ := accountFixture(t)
	ctx := context.Background()
	before, _ := s.accountView("owner", "a")
	active, done, _, _, err := s.admitAccount(ctx, "agent", "a", "evidence.search")
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	cases := []any{before.Account.Revision + 1, nil, -1, 1.5, "1"}
	for _, op := range []string{"account.access", "account.revoke", "account.disconnect", "account.reconnect", "account.session.clear"} {
		for _, revision := range cases {
			_, err = s.Call(ctx, "owner", op, map[string]any{"account_id": "a", "expected_revision": revision, "principals": []string{}, "principal": "agent"})
			if err == nil {
				t.Fatal("invalid revision accepted", op, revision)
			}
		}
	}
	select {
	case <-active.Done():
		t.Fatal("stale change canceled admitted work")
	default:
	}
	after, _ := s.accountView("owner", "a")
	if after.Account.Revision != before.Account.Revision || after.Quiescing || !contains(after.Account.Principals, "agent") {
		t.Fatal("stale change mutated policy")
	}
}

func TestAccountRevisionGuardPreservesNewPolicyAndPersists(t *testing.T) {
	s, _ := accountFixture(t)
	ctx := context.Background()
	before, _ := s.accountView("owner", "a")
	raw, err := s.Call(ctx, "owner", "account.access", map[string]any{"account_id": "a", "expected_revision": before.Account.Revision, "principals": []string{"agent"}, "grants": map[string][]string{"agent": {"account.get"}}})
	if err != nil {
		t.Fatal(err)
	}
	updated := raw.(AccountView)
	if updated.Account.Revision != before.Account.Revision+1 || updated.Quiescing {
		t.Fatal(updated)
	}
	for _, op := range []string{"account.access", "account.revoke", "account.disconnect", "account.session.clear"} {
		if _, err = s.Call(ctx, "owner", op, map[string]any{"account_id": "a", "expected_revision": before.Account.Revision, "principals": []string{}, "principal": "agent"}); err == nil {
			t.Fatal("stale write accepted", op)
		}
	}
	current, _ := s.accountView("owner", "a")
	if len(current.Account.Grants["agent"]) != 1 || current.Account.Revision != updated.Account.Revision {
		t.Fatal("new policy overwritten")
	}
	_, err = s.Call(ctx, "owner", "account.revoke", map[string]any{"account_id": "a", "expected_revision": updated.Account.Revision, "principal": "agent"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.accountView("agent", "a"); err == nil {
		t.Fatal("revoked principal retained access")
	}
	if _, err = s.accountView("agent", "b"); err != nil {
		t.Fatal("unrelated account affected", err)
	}
}

func TestAccountChangeFailedRenameDoesNotPublishOrCancel(t *testing.T) {
	s, root := accountFixture(t)
	active, done, _, _, err := s.admitAccount(context.Background(), "agent", "a", "evidence.search")
	if err != nil {
		t.Fatal(err)
	}
	defer done()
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
	defer func() { os.Remove(path); os.WriteFile(path, original, 0600) }()
	if _, err = s.Call(context.Background(), "owner", "account.revoke", map[string]any{"account_id": "a", "expected_revision": 1, "principal": "agent"}); err == nil {
		t.Fatal("rename failure accepted")
	}
	view, _ := s.accountView("owner", "a")
	if view.Account.Revision != 1 || view.Quiescing || !contains(view.Account.Principals, "agent") {
		t.Fatal("failed write published")
	}
	select {
	case <-active.Done():
		t.Fatal("failed change canceled work")
	default:
	}
}
