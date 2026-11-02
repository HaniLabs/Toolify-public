package admission

import (
	"context"
	"sync"
	"testing"
	"time"
)

func pool(t *testing.T, l Limits) *Pool {
	t.Helper()
	p, e := New(l)
	if e != nil {
		t.Fatal(e)
	}
	return p
}
func reserve(t *testing.T, p *Pool, n int) *Ticket {
	t.Helper()
	v, e := p.Reserve(n)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(v.Release)
	return v
}
func ready(t *Ticket) bool {
	select {
	case <-t.ready:
		return true
	default:
		return false
	}
}
func TestWeightedFIFOCancellationAndQueueBound(t *testing.T) {
	p := pool(t, Limits{MaxRunning: 3, MemoryMiB: 1024, MaxQueued: 2})
	first := reserve(t, p, 512)
	large := reserve(t, p, 768)
	small := reserve(t, p, 128)
	if !ready(first) || ready(large) || ready(small) {
		t.Fatal("memory bound or FIFO bypassed")
	}
	if _, e := p.Reserve(32); e == nil {
		t.Fatal("queue bound bypassed")
	}
	large.Release()
	if !ready(small) {
		t.Fatal("canceling blocked head did not admit next")
	}
	first.Release()
	small.Release()
	first.Release()
	if p.running != 0 || p.memory != 0 || len(p.queue) != 0 {
		t.Fatal("reservation leaked")
	}
	if _, e := p.Reserve(1025); e == nil {
		t.Fatal("impossible reservation accepted")
	}
	if e := p.Configure(DefaultLimits()); e == nil {
		t.Fatal("live configuration changed")
	}
}
func TestRunningBoundAndCanceledWait(t *testing.T) {
	p := pool(t, Limits{MaxRunning: 1, MemoryMiB: 1024, MaxQueued: 1})
	first := reserve(t, p, 32)
	second := reserve(t, p, 32)
	if ready(second) {
		t.Fatal("concurrency limit bypassed")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if e := second.Wait(ctx); e != context.Canceled {
		t.Fatal(e)
	}
	third := reserve(t, p, 32)
	first.Release()
	if e := third.Wait(context.Background()); e != nil {
		t.Fatal(e)
	}
	third.Release()
	if e := third.Wait(context.Background()); e == nil {
		t.Fatal("released ticket usable")
	}
}
func TestConcurrentReservationsStayBounded(t *testing.T) {
	p := pool(t, Limits{MaxRunning: 3, MemoryMiB: 384, MaxQueued: 256})
	var wg sync.WaitGroup
	var mu sync.Mutex
	active, bytes := 0, 0
	for i := 0; i < 60; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ticket, e := p.Reserve(128)
			if e != nil {
				t.Error(e)
				return
			}
			defer ticket.Release()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if e = ticket.Wait(ctx); e != nil {
				t.Error(e)
				return
			}
			mu.Lock()
			active++
			bytes += 128
			if active > 3 || bytes > 384 {
				t.Error("admission oversubscribed")
			}
			mu.Unlock()
			time.Sleep(time.Millisecond)
			mu.Lock()
			active--
			bytes -= 128
			mu.Unlock()
		}()
	}
	wg.Wait()
	if p.running != 0 || p.memory != 0 || len(p.queue) != 0 {
		t.Fatal("concurrent reservation leak")
	}
}
func TestZeroQueueAllowsImmediateOnly(t *testing.T) {
	p := pool(t, Limits{1, 256, 0})
	first := reserve(t, p, 256)
	if _, e := p.Reserve(32); e == nil {
		t.Fatal("waiting admitted")
	}
	first.Release()
	reserve(t, p, 256)
}
