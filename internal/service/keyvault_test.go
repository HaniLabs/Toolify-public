package service

import (
	"context"
	"testing"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/keyvault"
)

func TestKeyvaultCheckOwnerBoundary(t *testing.T) {
	s, _ := accountFixture(t)
	ctx := context.Background()
	if _, err := s.Call(ctx, "agent", "keyvault.check", nil); err == nil {
		t.Fatal("delegated provider status")
	}
	for _, args := range []map[string]any{{"home": "other"}, {"prompt": true}, {"account_id": "a"}} {
		if _, err := s.Call(ctx, "owner", "keyvault.check", args); err == nil {
			t.Fatal("provider override accepted")
		}
	}
	r, err := s.Call(ctx, "owner", "keyvault.check", nil)
	if err != nil || r.(keyvault.Report).Status != "unconfigured" {
		t.Fatal(r, err)
	}
	if !ownerOperation("keyvault.check") {
		t.Fatal("provider status can be delegated")
	}
	for _, option := range permissionCatalog(Environment{}).Operations {
		if option.ID == "keyvault.check" {
			t.Fatal("provider status in account grants")
		}
	}
	found := false
	for _, tool := range Tools() {
		if tool.Name == "keyvault_check" {
			found = true
		}
	}
	if !found {
		t.Fatal("MCP provider diagnostic missing")
	}
}
