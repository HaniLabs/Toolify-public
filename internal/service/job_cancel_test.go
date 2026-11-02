package service

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestJobCancellationJoinsWorkerAndAlreadyOwnedCaptureDrain(t *testing.T) {
	s, err := New(t.TempDir(), "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.state.Jobs["j"] = Job{ID: "j", AccountID: "a", State: "running", CaptureRunID: "r"}
	worker, capture := make(chan struct{}), make(chan struct{})
	s.jobDone["j"], s.captureDone["r"] = worker, capture
	canceled := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.cancels["j"] = cancel
	go func() { <-ctx.Done(); close(canceled) }()
	first, second := make(chan error, 1), make(chan error, 1)
	go func() { _, e := s.cancelJob(context.Background(), "a", "j"); first <- e }()
	select {
	case <-canceled:
	case <-time.After(time.Second):
		t.Fatal("worker not canceled")
	}
	go func() { _, e := s.cancelJob(context.Background(), "a", "j"); second <- e }()
	for _, returned := range []chan error{first, second} {
		select {
		case e := <-returned:
			t.Fatal("returned before teardown", e)
		case <-time.After(30 * time.Millisecond):
		}
	}
	close(worker)
	for _, returned := range []chan error{first, second} {
		select {
		case e := <-returned:
			t.Fatal("returned before capture drain", e)
		case <-time.After(30 * time.Millisecond):
		}
	}
	close(capture)
	for _, returned := range []chan error{first, second} {
		select {
		case e := <-returned:
			if e != nil {
				t.Fatal(e)
			}
		case <-time.After(time.Second):
			t.Fatal("cancel did not finish")
		}
	}
	if s.state.Jobs["j"].State != "canceled" {
		t.Fatal("cancel state lost")
	}
	delete(s.jobDone, "j")
	delete(s.captureDone, "r")
}
func TestJobCancelTimeoutDoesNotClaimDrain(t *testing.T) {
	s, err := New(t.TempDir(), "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.state.Jobs["j"] = Job{ID: "j", AccountID: "a", State: "running"}
	s.jobDone["j"] = make(chan struct{})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	j, err := s.cancelJob(ctx, "a", "j")
	if !errors.Is(err, context.DeadlineExceeded) || j.State != "canceled" {
		t.Fatal("false successful drain", j, err)
	}
	delete(s.jobDone, "j")
}
