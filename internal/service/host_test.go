package service

import (
	"context"
	"strings"
	"testing"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/cua"
)

func TestHostCheckIsOwnerOnlyAndStrict(t *testing.T) {
	s, _ := accountFixture(t)
	s.CuaBinary = "/nonexistent-driver-for-test"
	if _, err := s.Call(context.Background(), "agent", "host.check", nil); err == nil || !strings.Contains(err.Error(), "owner") {
		t.Fatal(err)
	}
	if _, err := s.Call(context.Background(), "owner", "host.check", map[string]any{"prompt": true}); err == nil {
		t.Fatal("prompt argument accepted")
	}
	raw, err := s.Call(context.Background(), "owner", "host.check", nil)
	if err != nil {
		t.Fatal(err)
	}
	r := raw.(cua.HostReport)
	if r.DriverStatus != "unavailable" || r.Permissions.Status != "unknown" || r.NativeDesktopAdapter {
		t.Fatal(r)
	}
	if !ownerOperation("host.check") {
		t.Fatal("host probe can be delegated")
	}
	for _, option := range permissionCatalog(Environment{}).Operations {
		if option.ID == "host.check" {
			t.Fatal("host probe in account grants")
		}
	}
}
