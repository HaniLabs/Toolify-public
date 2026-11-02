package appleevents

import (
	"context"
	"errors"
	"os"
	"testing"
)

func TestWorkerOwnershipFailureBeforeRequest(t *testing.T) {
	if !Available() {
		t.Skip("real worker process requires macOS/cgo")
	}
	binary, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	failed := errors.New("ownership journal unavailable")
	s := Supervisor{Executable: binary, Started: func(pid int) error {
		if pid <= 1 {
			t.Fatal(pid)
		}
		return failed
	}}
	r, e := s.Call(context.Background(), Target{42, "42:1:1", "org.workflow.Fixture"}, method(), "blue")
	if !errors.Is(e, failed) || !r.WorkerClosed || r.WorkerPID <= 1 || r.Dispatched || r.DispatchUncertain || r.ReplyVerified {
		t.Fatal(r, e)
	}
}
