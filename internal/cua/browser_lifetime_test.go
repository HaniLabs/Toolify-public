package cua

import (
	"context"
	"testing"
	"time"
)

func TestBrowserLifetimeCancellationAndRelease(t *testing.T) {
	parent, cancel := context.WithCancel(context.Background())
	process, release := browserProcessContext(parent, 50*time.Millisecond)
	defer release()
	cancel()
	if process.Err() != nil {
		t.Fatal("authority cancellation killed cleanup context immediately")
	}
	select {
	case <-process.Done():
	case <-time.After(time.Second):
		t.Fatal("stuck process not bounded")
	}
	release()
	release()
	parent, cancel = context.WithCancel(context.Background())
	cancel()
	process, release = browserProcessContext(parent, time.Second)
	defer release()
	if process.Err() == nil {
		t.Fatal("already canceled startup admitted")
	}
}
func TestCanceledBrowserCannotDispatch(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	browser := &Browser{authority: ctx}
	// A nil client makes any accidental dispatch fail the test immediately.
	if _, _, err := browser.CallMedia("get_browser_state", nil); err != context.Canceled {
		t.Fatal(err)
	}
}
