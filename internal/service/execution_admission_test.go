package service

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/admission"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

func admissionVersion(t *testing.T, s *Service, account string, memory int) workflow.Version {
	t.Helper()
	v, err := s.Workflows.Create(workflow.Spec{Name: "capacity", AccountID: account, Mode: "http", ReadOnly: true, MemoryMiB: memory, TimeoutSeconds: 3, AllowedOrigins: []string{"http://127.0.0.1:7320"}, Evidence: []string{"run/event"}, Source: "package main\nfunc main(){}"})
	if err != nil {
		t.Fatal(err)
	}
	return v
}
func TestQueuedJobCancellationAndCapacityAdmission(t *testing.T) {
	s, _ := accountFixture(t)
	if err := s.ConfigureExecutionLimits(admission.Limits{MaxRunning: 1, MemoryMiB: 256, MaxQueued: 1}); err != nil {
		t.Fatal(err)
	}
	held, err := s.execution.Reserve(256)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Release()
	v := admissionVersion(t, s, "a", 256)
	result, err := s.Call(context.Background(), "owner", "workflow.run", map[string]any{"account_id": "a", "version_id": v.ID, "input": map[string]any{}})
	if err != nil {
		t.Fatal(err)
	}
	job := result.(Job)
	if job.State != "queued" || job.Admission == nil || job.Admission.MemoryMiB != 256 || job.Admission.AdmittedAt != nil {
		t.Fatal("waiting job claimed execution", job)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	canceled, err := s.cancelJob(ctx, "a", job.ID)
	if err != nil || canceled.State != "canceled" {
		t.Fatal(canceled, err)
	}
	s.mu.Lock()
	got := s.state.Jobs[job.ID]
	lease := s.leases[s.state.Accounts["a"].EnvironmentID]
	s.mu.Unlock()
	if got.Admission.AdmittedAt != nil || got.Result != nil || got.CaptureRunID != "" || lease != "" {
		t.Fatal("queued cancel dispatched or retained lease")
	}
	probe, err := s.execution.Reserve(256)
	if err != nil {
		t.Fatal("joined cancellation retained capacity", err)
	}
	probe.Release()
	// Impossible work must fail before adding a job or consuming an environment.
	large := admissionVersion(t, s, "a", 512)
	_, err = s.Call(context.Background(), "owner", "workflow.run", map[string]any{"account_id": "a", "version_id": large.ID, "input": map[string]any{}})
	if err == nil || !strings.Contains(err.Error(), "capacity") {
		t.Fatal(err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.state.Jobs) != 1 {
		t.Fatal("refused admission persisted job")
	}
}
func TestValidationWaitSharesExecutionCapacity(t *testing.T) {
	s, _ := accountFixture(t)
	if err := s.ConfigureExecutionLimits(admission.Limits{MaxRunning: 1, MemoryMiB: 256, MaxQueued: 1}); err != nil {
		t.Fatal(err)
	}
	held, _ := s.execution.Reserve(256)
	defer held.Release()
	v := admissionVersion(t, s, "a", 256)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err := s.Call(ctx, "owner", "workflow.validate", map[string]any{"account_id": "a", "version_id": v.ID, "cases": []any{map[string]any{"input": json.RawMessage(`{}`), "expected": json.RawMessage(`{}`)}}})
	if err != context.DeadlineExceeded {
		t.Fatal("validation did not wait for shared capacity", err)
	}
	probe, err := s.execution.Reserve(256)
	if err != nil {
		t.Fatal("canceled validation leaked queue", err)
	}
	probe.Release()
}
func TestQueueFullRefusesBeforeJobPersistence(t *testing.T) {
	s, _ := accountFixture(t)
	if err := s.ConfigureExecutionLimits(admission.Limits{MaxRunning: 1, MemoryMiB: 256, MaxQueued: 0}); err != nil {
		t.Fatal(err)
	}
	held, _ := s.execution.Reserve(256)
	defer held.Release()
	v := admissionVersion(t, s, "a", 256)
	_, err := s.Call(context.Background(), "owner", "workflow.run", map[string]any{"account_id": "a", "version_id": v.ID, "input": map[string]any{}})
	if err == nil || !strings.Contains(err.Error(), "queue is full") {
		t.Fatal(err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.state.Jobs) != 0 || len(s.leases) != 0 {
		t.Fatal("queue refusal retained job or environment")
	}
}

// Metadata-only fixtures deliberately have no runnable binary: a failure before
// admission must not reach authentication or the process runner.
func TestQueuedJobRechecksAccountRevision(t *testing.T) {
	s, _ := accountFixture(t)
	s.ConfigureExecutionLimits(admission.Limits{MaxRunning: 1, MemoryMiB: 256, MaxQueued: 1})
	held, _ := s.execution.Reserve(256)
	defer held.Release()
	v := admissionVersion(t, s, "a", 256)
	result, err := s.Call(context.Background(), "owner", "workflow.run", map[string]any{"account_id": "a", "version_id": v.ID, "input": map[string]any{}})
	if err != nil {
		t.Fatal(err)
	}
	j := result.(Job)
	s.mu.Lock()
	done := s.jobDone[j.ID]
	a := s.state.Accounts["a"]
	a.Revision++
	s.state.Accounts["a"] = a
	s.mu.Unlock()
	held.Release()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("queued job failed to settle")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	got := s.state.Jobs[j.ID]
	if got.State != "failed" || !strings.Contains(got.Error, "authority changed") || got.Admission.AdmittedAt != nil || got.Result != nil {
		t.Fatal(got)
	}
}
func TestQueuedApprovalExpiresBeforeRuntime(t *testing.T) {
	s, a, env, v := transactionSetup(t, "http://127.0.0.1:7321")
	s.ConfigureExecutionLimits(admission.Limits{MaxRunning: 1, MemoryMiB: 256, MaxQueued: 1})
	held, _ := s.execution.Reserve(256)
	defer held.Release()
	j := pendingWrite(t, s, a, env, v)
	s.mu.Lock()
	plan := *j.Plan
	plan.Expires = time.Now().Add(150 * time.Millisecond)
	plan.Digest = planDigest(plan)
	j.Plan = &plan
	s.state.Jobs[j.ID] = j
	s.mu.Unlock()
	_, err := s.approveJob(a, env, map[string]any{"job_id": j.ID, "plan_digest": j.Plan.Digest})
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	done := s.jobDone[j.ID]
	s.mu.Unlock()
	<-time.After(time.Until(plan.Expires) + time.Millisecond)
	held.Release()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("expired job failed to settle")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	got := s.state.Jobs[j.ID]
	if got.State != "failed" || !strings.Contains(got.Error, "expired") || got.Admission.AdmittedAt != nil || got.Transaction != nil || got.Result != nil {
		t.Fatal(got)
	}
}
