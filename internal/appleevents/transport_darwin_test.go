//go:build darwin && cgo

package appleevents

import (
	"context"
	"fmt"
	"os"
	"testing"
)

func TestForeignOrRecycledBindingRefusedBeforePermissionAndDispatch(t *testing.T) {
	target := Target{PID: os.Getpid(), ProcessIdentity: "invalid", BundleID: "org.workflow.Fixture"}
	for _, id := range []string{"invalid", "999:1:1"} {
		target.ProcessIdentity = id
		r, e := CheckPermission(context.Background(), target, method())
		if e == nil || r.Dispatched {
			t.Fatal(r, e)
		}
	}
	// Valid-shaped current PID but wrong kernel birth must be rejected by the real C adapter.
	target.ProcessIdentity = fmt.Sprintf("%d:1:1", os.Getpid())
	r, e := CheckPermission(context.Background(), target, method())
	if e == nil || r.Status != -600 || r.Dispatched || r.PermissionStatus != 0 {
		t.Fatal(r, e)
	}
}
