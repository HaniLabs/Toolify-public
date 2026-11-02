package service

import (
	"context"
	"testing"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/spaces"
)

func TestSpaceCheckAuthorityAndConfiguration(t *testing.T) {
	s, _ := accountFixture(t)
	s.state.Environments["linux"] = Environment{ID: "linux", Kind: "linux-space", Space: &spaces.Target{Name: "local:test", WindowTitle: "Form"}}
	ctx := context.Background()
	for _, principal := range []string{"agent", "limited"} {
		if _, err := s.Call(ctx, principal, "space.check", map[string]any{"environment_id": "linux"}); err == nil {
			t.Fatal("delegated diagnostic")
		}
	}
	for _, args := range []map[string]any{nil, {"environment_id": 1}, {"environment_id": "missing"}, {"environment_id": "linux", "name": "local:other"}} {
		if _, err := s.Call(ctx, "owner", "space.check", args); err == nil {
			t.Fatal("invalid diagnostic arguments accepted", args)
		}
	}
	x, err := s.Call(ctx, "owner", "space.check", map[string]any{"environment_id": "linux"})
	if err != nil || x.(spaces.Readiness).Status != "unconfigured" {
		t.Fatal(x, err)
	}
	if len(s.state.Captures) != 0 || len(s.leases) != 0 {
		t.Fatal("diagnostic admitted capture or lease")
	}
	if !ownerOperation("space.check") {
		t.Fatal("delegatable diagnostic")
	}
	for _, option := range permissionCatalog(s.state.Environments["linux"]).Operations {
		if option.ID == "space.check" {
			t.Fatal("diagnostic in delegated catalog")
		}
	}
	found := false
	for _, tool := range Tools() {
		if tool.Name == "space_check" {
			found = true
		}
	}
	if !found {
		t.Fatal("missing MCP tool")
	}
}
