package service

import (
	"context"
	"testing"
	"time"
)

func TestScheduleClaimIsDurableAndDoesNotBurst(t *testing.T) {
	root := t.TempDir()
	s, _ := New(root, "missing-go", "missing-cua")
	s.state.Schedules["one"] = Schedule{ID: "one", AccountID: "missing", Next: time.Now().Add(-time.Hour), Enabled: true}
	s.state.Schedules["repeat"] = Schedule{ID: "repeat", AccountID: "missing", Next: time.Now().Add(-time.Hour), IntervalSeconds: 60, Enabled: true}
	now := time.Now()
	s.Tick(context.Background(), now)
	if s.state.Schedules["one"].Enabled {
		t.Fatal("one-shot remained due")
	}
	if s.state.Schedules["repeat"].Next.Before(now) {
		t.Fatal("catch-up burst")
	}
	if s.state.Schedules["one"].LastError == "" {
		t.Fatal("dispatch failure missing")
	}
	if e := s.Close(); e != nil {
		t.Fatal(e)
	}
	s2, e := New(root, "missing-go", "missing-cua")
	if e != nil {
		t.Fatal(e)
	}
	defer s2.Close()
	if s2.state.Schedules["one"].Enabled || s2.state.Schedules["one"].LastError == "" {
		t.Fatal("schedule outcome not durable")
	}
}
