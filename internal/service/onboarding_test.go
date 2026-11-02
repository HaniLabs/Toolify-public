package service

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestBrowserAccountCreationIsolationAndRestart(t *testing.T) {
	root := t.TempDir()
	s, err := New(root, "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { s.Close() }()
	ctx := context.Background()
	args := map[string]any{"id": "new-account", "origins": []string{"https://example.com"}, "browser_settings": map[string]any{"languages": []string{"fr-FR", "en"}}}
	if _, err = s.Call(ctx, "reader", "account.create", args); err == nil {
		t.Fatal("non-owner created account")
	}
	created, err := s.Call(ctx, "owner", "account.create", args)
	if err != nil {
		t.Fatal(err)
	}
	result := created.(map[string]any)
	a := result["account"].(Account)
	env := result["environment"].(Environment)
	if len(a.Principals) != 0 || a.ExpectedIdentity != "" || a.IdentityURL != "" || a.State != "active" || env.Profile == "" || result["authentication"] != "not verified" {
		t.Fatal(result)
	}
	if _, err = s.Call(ctx, "reader", "account.get", map[string]any{"account_id": a.ID}); err == nil {
		t.Fatal("created account leaked to reader")
	}
	if _, err = s.Call(ctx, "owner", "account.create", args); err == nil {
		t.Fatal("duplicate accepted")
	}
	args["id"] = "second-account"
	other, err := s.Call(ctx, "owner", "account.create", args)
	if err != nil {
		t.Fatal(err)
	}
	otherEnv := other.(map[string]any)["environment"].(Environment)
	if env.ID == otherEnv.ID || env.Profile == otherEnv.Profile {
		t.Fatal("profile reused")
	}
	if len(s.state.Environments) != 2 || len(s.state.Accounts) != 2 {
		t.Fatal("orphan configuration")
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = New(root, "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	restored := s.state.Environments[a.EnvironmentID]
	if restored.Profile != env.Profile || len(restored.BrowserSettings.Languages) != 2 || len(s.state.Accounts) != 2 {
		t.Fatal("creation did not persist")
	}
	for _, principal := range []string{"owner", "reader"} {
		page, err := s.Call(ctx, principal, "account.list", nil)
		if err != nil {
			t.Fatal(err)
		}
		if page.(Page).CanCreateAccount != (principal == "owner") {
			t.Fatal("wrong creation affordance")
		}
	}
	if validateAccess(Account{Principals: []string{"reader"}, Grants: map[string][]string{"reader": {"account.create"}}}) == nil {
		t.Fatal("creation delegated")
	}
}

func TestBrowserAccountCreationRejectsInvalidWithoutOrphans(t *testing.T) {
	s, _ := accountFixture(t)
	cases := []map[string]any{
		{"id": "c", "origins": []string{"https://:443"}},
		{"id": "c", "origins": []string{"https://example.com?"}},
		{"id": "c", "origins": []string{"https://example.com#"}},
		{"id": "c", "origins": []string{"https://example.com"}, "browser_settings": map[string]any{"password": "never-save"}},
		{"id": "bad id", "origins": []string{"https://example.com"}},
		{"id": "c", "origins": []string{}},
		{"id": "c", "origins": []string{"https://example.com/path"}},
		{"id": "c", "origins": []string{"https://example.com", "https://example.com"}},
		{"id": "c", "origins": []string{"https://example.com"}, "principals": []string{"reader"}},
		{"id": "c", "origins": []string{"https://example.com"}, "browser_settings": map[string]any{"languages": []string{"*"}}},
	}
	for _, args := range cases {
		if _, err := s.Call(context.Background(), "owner", "account.create", args); err == nil {
			t.Fatal("accepted", args)
		}
	}
	if len(s.state.Accounts) != 2 || len(s.state.Environments) != 2 {
		t.Fatal("invalid creation left state")
	}
}

func TestBrowserAccountCreationPersistenceFailureAndConcurrentRetry(t *testing.T) {
	s, root := accountFixture(t)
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
	args := map[string]any{"id": "new", "origins": []string{"https://example.com"}}
	if _, err = s.Call(context.Background(), "owner", "account.create", args); err == nil {
		t.Fatal("failed rename accepted")
	}
	if len(s.state.Accounts) != 2 || len(s.state.Environments) != 2 {
		t.Fatal("failed persistence published records")
	}
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	results := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, e := s.Call(context.Background(), "owner", "account.create", args)
			results <- e
		}()
	}
	wg.Wait()
	close(results)
	success := 0
	for e := range results {
		if e == nil {
			success++
		}
	}
	if success != 1 || len(s.state.Accounts) != 3 || len(s.state.Environments) != 3 {
		t.Fatal("concurrent duplicate", success)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var persisted State
	if err = json.Unmarshal(raw, &persisted); err != nil {
		t.Fatal(err)
	}
	if len(persisted.Accounts) != 3 || len(persisted.Environments) != 3 {
		t.Fatal("partial durable state")
	}
}
