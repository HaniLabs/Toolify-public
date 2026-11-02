package service

import (
	"context"
	"testing"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/android"
)

func TestAndroidHostOwnerBoundary(t *testing.T) {
	s, _ := accountFixture(t)
	for _, args := range []map[string]any{nil, {"address": "127.0.0.1:5037"}} {
		if _, err := s.Call(context.Background(), "agent", "android.host.check", args); err == nil {
			t.Fatal("non-owner accepted")
		}
	}
	if _, err := s.Call(context.Background(), "owner", "android.host.check", map[string]any{"address": "127.0.0.1:5037"}); err == nil {
		t.Fatal("per-call override accepted")
	}
	raw, err := s.Call(context.Background(), "owner", "android.host.check", nil)
	if err != nil || raw.(android.HostReport).Status != "unconfigured" {
		t.Fatal(raw, err)
	}
	if !ownerOperation("android.host.check") {
		t.Fatal("delegatable host inventory")
	}
	for _, option := range permissionCatalog(Environment{}).Operations {
		if option.ID == "android.host.check" {
			t.Fatal("account grant exposes host devices")
		}
	}
	found := false
	for _, tool := range Tools() {
		if tool.Name == "android_host_check" {
			found = true
		}
	}
	if !found {
		t.Fatal("missing MCP tool")
	}
}
