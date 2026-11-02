package service

import (
	"context"
	"errors"
	"time"
)

// cancelJob joins the worker, which owns executable/broker/capture teardown.
// Retained sign-in sessions have no worker and are drained explicitly. A second
// cancel still waits on the same handles even after canceled state is durable.
func (s *Service) cancelJob(ctx context.Context, account, id string) (Job, error) {
	s.mu.Lock()
	j, ok := s.state.Jobs[id]
	if !ok || j.AccountID != account {
		s.mu.Unlock()
		return Job{}, errors.New("job unavailable")
	}
	var err error
	if j.State == "queued" || j.State == "running" || j.State == "needs-sign-in" || j.State == "needs-approval" {
		j.State = "canceled"
		if uncertain(j) {
			j.State = "needs-reconciliation"
			j.Error = "execution canceled after submission intent; reconcile before retry"
		}
		j.Updated = time.Now().UTC()
		s.state.Jobs[id] = j
		err = s.save()
	}
	if cancel := s.cancels[id]; cancel != nil {
		cancel()
	}
	workerDone := s.jobDone[id]
	c := s.captures[j.CaptureRunID]
	captureDone := s.captureDone[j.CaptureRunID]
	s.mu.Unlock()
	if workerDone == nil && c != nil && c.Scope.AccountID == account {
		// A retained sign-in capture has no running Go worker. Let its owned
		// browser/MCP finish graceful shutdown and registration cleanup before
		// canceling the capture context; cancellation kills that control channel.
		// A stuck owner action still gets a bounded cancellation fallback.
		force := time.AfterFunc(5*time.Second, c.cancel)
		// Another cancel or account change may already own stopCapture. Join
		// the captured done handle below and judge the durable cleanup record.
		s.stopCapture(account, j.CaptureRunID)
		force.Stop()
	}
	for _, done := range []chan struct{}{workerDone, captureDone} {
		if done != nil {
			select {
			case <-done:
			case <-ctx.Done():
				return j, errors.Join(err, ctx.Err())
			}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	j = s.state.Jobs[id]
	if record, ok := s.state.Captures[j.CaptureRunID]; ok && record.cleanupUnresolved() {
		err = errors.Join(err, errors.New("canceled job capture cleanup remains unverified"))
	}
	return j, err
}
