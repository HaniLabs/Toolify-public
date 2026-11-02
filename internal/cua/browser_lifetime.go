package cua

import (
	"context"
	"sync"
	"time"
)

const browserCancelGrace = 5 * time.Second

// browserProcessContext separates cancellation of authority from termination of
// the owned MCP process. The coordinator drains the capture and closes Driver
// during this grace period. A stuck startup/RPC is still forcibly interrupted.
// release must run after process cleanup, including failed initialization.
func browserProcessContext(parent context.Context, grace time.Duration) (context.Context, func()) {
	ctx, cancel := context.WithCancel(context.Background())
	if parent.Err() != nil {
		cancel()
		return ctx, func() {}
	}
	done, stopped := make(chan struct{}), make(chan struct{})
	var once sync.Once
	go func() {
		defer close(stopped)
		defer cancel()
		select {
		case <-done:
			return
		case <-parent.Done():
			timer := time.NewTimer(grace)
			defer timer.Stop()
			select {
			case <-done:
			case <-timer.C:
			}
		}
	}()
	return ctx, func() { once.Do(func() { close(done) }); <-stopped }
}
