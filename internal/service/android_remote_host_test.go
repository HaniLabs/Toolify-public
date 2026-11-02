package service

import (
	"context"
	"testing"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/android"
)

func TestRemoteHostOwnerBoundary(t *testing.T) {
	s, _ := accountFixture(t)
	ctx := context.Background()
	if _, err := s.Call(ctx, "agent", "android.remote_host.check", nil); err == nil {
		t.Fatal("delegated host inventory")
	}
	if _, err := s.Call(ctx, "owner", "android.remote_host.check", map[string]any{"address": "127.0.0.1:22"}); err == nil {
		t.Fatal("caller override")
	}
	r, err := s.Call(ctx, "owner", "android.remote_host.check", nil)
	if err != nil || r.(android.RemoteHostReport).Status != "unconfigured" {
		t.Fatal(r, err)
	}
	if !ownerOperation("android.remote_host.check") {
		t.Fatal("delegatable operation")
	}
	found := false
	for _, tool := range Tools() {
		if tool.Name == "android_remote_host_check" {
			found = true
		}
	}
	if !found {
		t.Fatal("MCP tool missing")
	}
}
