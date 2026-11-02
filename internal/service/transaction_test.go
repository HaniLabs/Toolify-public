package service

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/broker"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/storage"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

func transactionSetup(t *testing.T, origin string) (*Service, Account, Environment, workflow.Version) {
	t.Helper()
	s, err := New(t.TempDir(), "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	env := Environment{ID: "env", Kind: "browser", Origins: []string{origin}, HTTPRules: []broker.Rule{{ID: "reserve", URL: origin + "/submit", Method: "POST", Network: "loopback", Auth: true, MaxCalls: 1, MaxResponseBytes: 4096, Write: &broker.WritePolicy{VerifyURL: origin + "/receipt", Fields: map[string]broker.Parameter{"quantity": {Required: true, MaxBytes: 1, Pattern: "[1-3]"}}}}}}
	a := Account{ID: "a", EnvironmentID: env.ID, ExpectedIdentity: "alice", IdentityURL: origin + "/identity", Revision: 1, State: "active", Principals: []string{"agent"}, Grants: map[string][]string{"agent": {"workflow.run", "workflow.validate", "job.get"}}, HTTPOperations: map[string][]string{"agent": {"reserve"}}}
	s.state.Accounts[a.ID] = a
	s.state.Environments[env.ID] = env
	v, err := s.Workflows.Create(workflow.Spec{Name: "write", AccountID: a.ID, Mode: "http", Transport: "broker", Operations: []string{"reserve"}, RequiresAuth: true, Source: "package main;func main(){}", AllowedOrigins: []string{origin}, Evidence: []string{"run/event"}, TimeoutSeconds: 5})
	if err != nil {
		t.Fatal(err)
	}
	v.Built = true
	v.Validated = true
	v.BinarySHA256 = "test-metadata-only"
	if err = storage.WriteJSON(filepath.Join(s.Workflows.Root, v.ID, "version.json"), v); err != nil {
		t.Fatal(err)
	}
	return s, a, env, v
}
func pendingWrite(t *testing.T, s *Service, a Account, env Environment, v workflow.Version) Job {
	t.Helper()
	j, err := s.enqueue(a, env, "agent", v.ID, json.RawMessage(`{"quantity":"2"}`))
	if err != nil {
		t.Fatal(err)
	}
	if j.State != "needs-approval" || j.Transaction != nil {
		t.Fatal(j)
	}
	return j
}
func TestWritePlanBindingAndOwnerAuthority(t *testing.T) {
	s, a, env, v := transactionSetup(t, "http://127.0.0.1:7321")
	j := pendingWrite(t, s, a, env, v)
	for _, op := range []string{"job.approve", "job.reconcile"} {
		if _, err := s.Call(context.Background(), "agent", op, map[string]any{"account_id": a.ID, "job_id": j.ID, "plan_digest": j.Plan.Digest}); err == nil {
			t.Fatal("agent used owner action", op)
		}
	}
	if _, err := s.approveJob(a, env, map[string]any{"job_id": j.ID, "plan_digest": "wrong"}); err == nil {
		t.Fatal("wrong digest")
	}
	if _, err := s.enqueue(a, env, "agent", v.ID, json.RawMessage(`{"quantity":"4"}`)); err == nil {
		t.Fatal("limit bypass")
	}
	func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if err := s.checkPlanLocked(a, env, j); err != nil {
			t.Fatal(err)
		}
		changed := j
		changed.Input = json.RawMessage(`{"quantity":"3"}`)
		if s.checkPlanLocked(a, env, changed) == nil {
			t.Fatal("input change accepted")
		}
		changed = j
		p := *j.Plan
		p.Expires = time.Now().Add(-time.Second)
		p.Digest = planDigest(p)
		changed.Plan = &p
		if s.checkPlanLocked(a, env, changed) == nil {
			t.Fatal("expired accepted")
		}
		changedAccount := a
		changedAccount.Revision++
		if s.checkPlanLocked(changedAccount, env, j) == nil {
			t.Fatal("revision accepted")
		}
	}()
	if _, err := s.schedule("owner", a.ID, "schedule.create", map[string]any{"version_id": v.ID, "next": time.Now().Add(time.Hour)}); err == nil {
		t.Fatal("write schedule admitted")
	}
	if _, err := s.Workflows.RunAuthorized(context.Background(), v.ID, j.Input, false, `{"cookie":"secret"}`, env.HTTPRules); err == nil {
		t.Fatal("unapproved execution admitted")
	}
}
func TestDurableIntentCancellationRestartAndReadOnlyReconciliation(t *testing.T) {
	var posts, gets atomic.Int32
	var visible atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			posts.Add(1)
			t.Error("reconciliation submitted")
		}
		if r.URL.Path == "/identity" {
			json.NewEncoder(w).Encode(map[string]string{"identity": "alice"})
			return
		}
		gets.Add(1)
		if !visible.Load() {
			w.WriteHeader(404)
			return
		}
		json.NewEncoder(w).Encode(broker.Receipt{Key: r.URL.Query().Get("idempotency_key"), Identity: "alice", Status: "committed", Fields: map[string]string{"quantity": "2"}})
	}))
	defer server.Close()
	s, a, env, v := transactionSetup(t, server.URL)
	j := pendingWrite(t, s, a, env, v)
	j.State = "running"
	j.ApprovedAt = time.Now()
	s.state.Jobs[j.ID] = j
	grant := s.writeGrant(a, env, j)
	var wg sync.WaitGroup
	var success atomic.Int32
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if grant.BeforeSend(context.Background()) == nil {
				success.Add(1)
			}
		}()
	}
	wg.Wait()
	if success.Load() != 1 {
		t.Fatal("intent consumed more than once")
	}
	var disk State
	raw, _ := os.ReadFile(filepath.Join(s.root, "state.json"))
	json.Unmarshal(raw, &disk)
	if !uncertain(disk.Jobs[j.ID]) {
		t.Fatal("intent not durable")
	}
	if _, err := s.Call(context.Background(), "owner", "job.cancel", map[string]any{"account_id": a.ID, "job_id": j.ID}); err != nil {
		t.Fatal(err)
	}
	if s.state.Jobs[j.ID].State != "needs-reconciliation" {
		t.Fatal("cancel erased uncertainty")
	}
	if _, err := s.enqueue(a, env, "agent", v.ID, j.Input); err == nil {
		t.Fatal("equivalent replacement admitted")
	}
	// Simulate process death after durable intent, before any HTTP result.
	current := s.state.Jobs[j.ID]
	current.State = "running"
	s.state.Jobs[j.ID] = current
	s.save()
	root := s.root
	s.Close()
	reopened, err := New(root, "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if reopened.state.Jobs[j.ID].State != "needs-reconciliation" {
		t.Fatal("restart lost uncertainty")
	}
	material := SessionMaterial{Cookie: "sid=secret", Origin: server.URL, Identity: "alice", Expires: time.Now().Add(time.Hour)}
	raw, _ = json.Marshal(material)
	ev, err := reopened.Evidence.Append(evidence.Event{RunID: "auth-run", AccountID: a.ID, EnvironmentID: env.ID, Kind: "auth.handoff", Data: map[string]any{}}, raw)
	if err != nil {
		t.Fatal(err)
	}
	reopened.state.Sessions[a.ID] = SessionRef{RunID: "auth-run", Artifact: ev.Artifact, Identity: "alice", Expires: material.Expires}
	if _, err = reopened.reconcileJob(context.Background(), a, env, j.ID); err == nil || reopened.state.Jobs[j.ID].State != "needs-reconciliation" {
		t.Fatal("absence treated as failure proof")
	}
	visible.Store(true)
	result, err := reopened.reconcileJob(context.Background(), a, env, j.ID)
	if err != nil || result.State != "reconciled" || result.Transaction.Receipt == nil || result.Result != nil || posts.Load() != 0 || gets.Load() != 2 {
		t.Fatal(result, err, posts.Load(), gets.Load())
	}
	if _, err = reopened.approveJob(a, env, map[string]any{"job_id": j.ID, "plan_digest": j.Plan.Digest}); err == nil {
		t.Fatal("reconciled job replayed")
	}
	// Receipt persistence and the final state update are separate crash points.
	result.State = "needs-reconciliation"
	reopened.state.Jobs[j.ID] = result
	if err = reopened.save(); err != nil {
		t.Fatal(err)
	}
	reopened.Close()
	restored, err := New(root, "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	if restored.state.Jobs[j.ID].State != "reconciled" || restored.state.Jobs[j.ID].Transaction.Receipt == nil || posts.Load() != 0 {
		t.Fatal("saved receipt stranded after restart")
	}
}
func TestPendingApprovalRevocationAndValidationAdmission(t *testing.T) {
	s, a, env, v := transactionSetup(t, "http://127.0.0.1:7321")
	j := pendingWrite(t, s, a, env, v)
	cases := []workflow.Validation{{Input: json.RawMessage(`{"quantity":"1"}`), Expected: json.RawMessage(`{}`), OutcomeEvidence: "fresh/event1"}, {Input: json.RawMessage(`{"quantity":"3"}`), Expected: json.RawMessage(`{}`), OutcomeEvidence: "fresh/event2"}}
	jobs, err := s.prepareWriteValidation(a, env, "agent", v, cases)
	if err != nil || len(jobs) != 2 {
		t.Fatal(err)
	}
	for _, j := range jobs {
		if j.State != "needs-approval" || j.Transaction != nil || j.Validation == nil {
			t.Fatal(j)
		}
	}
	if _, err = s.Workflows.ValidateAuthorized(context.Background(), v.ID, cases, "", env.HTTPRules); err == nil {
		t.Fatal("unapproved validation allowed")
	}
	if _, err = s.Call(context.Background(), "owner", "account.revoke", map[string]any{"account_id": a.ID, "principal": "agent"}); err != nil {
		t.Fatal(err)
	}
	if s.state.Jobs[j.ID].State != "canceled" {
		t.Fatal("pending approval survived revocation")
	}
	if _, err = s.approveJob(a, env, map[string]any{"job_id": j.ID, "plan_digest": j.Plan.Digest}); err == nil {
		t.Fatal("revoked plan approved")
	}
}

func TestWriteValidationUsesExactJSONStructure(t *testing.T) {
	if equalJSON(json.RawMessage(`9007199254740992`), json.RawMessage(`9007199254740993`)) {
		t.Fatal("large integers collapsed")
	}
	if !equalJSON(json.RawMessage(`{"status":"committed","fields":{"sku":"P-201","quantity":"1"}}`), json.RawMessage(`{"fields":{"quantity":"1","sku":"P-201"},"status":"committed"}`)) {
		t.Fatal("object key order changed outcome")
	}
	if equalJSON(json.RawMessage(`{"extra":{"status":"committed"}}`), json.RawMessage(`{"status":"committed"}`)) {
		t.Fatal("nested partial output accepted")
	}
}
