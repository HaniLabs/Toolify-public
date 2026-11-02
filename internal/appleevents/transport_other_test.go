//go:build !darwin || !cgo

package appleevents

import (
	"context"
	"testing"
)

func TestUnsupportedBuildRefusesAppleEvents(t *testing.T) {
	if Available() {
		t.Fatal("unsupported availability")
	}
	r, e := Call(context.Background(), Target{PID: 42, ProcessIdentity: "42:1:1", BundleID: "org.workflow.Fixture"}, method(), "blue")
	if e == nil || r.Dispatched {
		t.Fatal(r, e)
	}
}
