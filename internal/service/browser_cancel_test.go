package service

import (
	"context"
	"errors"
	"testing"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/collector"
)

func TestCanceledCaptureCannotDispatchDuringCleanupGrace(t *testing.T) {
	s, _ := New(t.TempDir(), "missing-go", "missing-cua")
	defer func() { s.captures = map[string]*Capture{}; s.Close() }()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	capture := &Capture{ctx: ctx, cancel: cancel, Scope: collector.Scope{AccountID: "a", RunID: "run", EnvironmentID: "env"}}
	s.captures["run"] = capture
	// No browser exists: dispatch would panic instead of refusing at authority admission.
	_, err := s.actionFor(context.Background(), "a", Environment{ID: "env"}, map[string]any{"run_id": "run", "tool": "get_browser_state"}, "")
	if !errors.Is(err, context.Canceled) || capture.Actions != 0 {
		t.Fatal("canceled capture dispatched", err)
	}
}
