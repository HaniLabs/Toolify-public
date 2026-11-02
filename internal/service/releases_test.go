package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/storage"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

// Synthetic durable records test selection semantics, not outcome verification.
// The real compiler/Cua proof is scripts/verify_releases.py.
func releaseFixture(t *testing.T, s *Service, name string) workflow.Version {
	t.Helper()
	v, err := s.Workflows.Create(workflow.Spec{Name: name, AccountID: "a", Mode: "http", ReadOnly: true, TimeoutSeconds: 2, AllowedOrigins: []string{"http://127.0.0.1:7320"}, Evidence: []string{"synthetic/event"}, Source: "package main\nfunc main(){}"})
	if err != nil {
		t.Fatal(err)
	}
	binary := []byte("synthetic binary, never executed")
	sum := sha256.Sum256(binary)
	v.Built = true
	v.Validated = true
	v.BinarySHA256 = hex.EncodeToString(sum[:])
	for _, input := range []string{`{"q":1}`, `{"q":2}`} {
		v.Validation = append(v.Validation, workflow.Validation{Input: json.RawMessage(input), Expected: json.RawMessage(`{"ok":true}`), Actual: json.RawMessage(`{"ok":true}`), Match: true, At: time.Now().UTC()})
	}
	dir := filepath.Join(s.Workflows.Root, v.ID)
	if err = os.WriteFile(filepath.Join(dir, "program"), binary, 0700); err != nil {
		t.Fatal(err)
	}
	if err = storage.WriteJSON(filepath.Join(dir, "version.json"), v); err != nil {
		t.Fatal(err)
	}
	return v
}
func promote(t *testing.T, s *Service, id string, revision uint64) (WorkflowRelease, error) {
	t.Helper()
	out, err := s.Call(context.Background(), "owner", "workflow.promote", map[string]any{"account_id": "a", "version_id": id, "expected_revision": revision})
	if err != nil {
		return WorkflowRelease{}, err
	}
	return out.(WorkflowRelease), nil
}
func TestReleaseCASRollbackSealingAndPersistence(t *testing.T) {
	s, root := accountFixture(t)
	v1 := releaseFixture(t, s, "lookup")
	v2 := releaseFixture(t, s, "lookup")
	first, err := promote(t, s, v1.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if first.Revision != 1 || first.VersionID != v1.ID {
		t.Fatal(first)
	}
	if _, err = promote(t, s, v2.ID, 0); err == nil {
		t.Fatal("stale promotion accepted")
	}
	for _, op := range []string{"workflow.build", "workflow.validate"} {
		if _, err = s.Call(context.Background(), "owner", op, map[string]any{"account_id": "a", "version_id": v1.ID}); err == nil || !strings.Contains(err.Error(), "sealed") {
			t.Fatal("release mutation accepted", op, err)
		}
	}
	if _, err = s.Workflows.RecordValidation(v1.ID, workflow.Validation{}); err == nil {
		t.Fatal("asynchronous mutation accepted")
	}
	second, err := promote(t, s, v2.ID, 1)
	if err != nil || second.PreviousVersionID != v1.ID {
		t.Fatal(second, err)
	}
	rollback, err := promote(t, s, v1.ID, 2)
	if err != nil || rollback.Revision != 3 || rollback.PreviousVersionID != v2.ID {
		t.Fatal(rollback, err)
	}
	if _, err = promote(t, s, v2.ID, 1); err == nil {
		t.Fatal("ABA stale revision accepted")
	}
	if _, err = s.Call(context.Background(), "agent", "workflow.promote", map[string]any{"account_id": "a", "version_id": v2.ID, "expected_revision": 3}); err == nil {
		t.Fatal("delegated promotion accepted")
	}
	if _, err = s.Call(context.Background(), "owner", "account.access", map[string]any{"account_id": "a", "principals": []string{"agent"}, "grants": map[string][]string{"agent": {"workflow.promote"}}}); err == nil {
		t.Fatal("owner promotion authority delegated")
	}
	out, err := s.Call(context.Background(), "agent", "workflow.resolve", map[string]any{"account_id": "a", "workflow_name": "lookup"})
	if err != nil || out.(WorkflowRelease).VersionID != v1.ID {
		t.Fatal(out, err)
	}
	if _, err = s.Call(context.Background(), "owner", "workflow.resolve", map[string]any{"account_id": "b", "workflow_name": "lookup"}); err == nil {
		t.Fatal("cross account selection")
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	restored, err := New(root, "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	got, err := restored.resolveWorkflow("a", "lookup")
	if err != nil || got != rollback {
		t.Fatal("release not durable", got, err)
	}
}
func TestConcurrentReleasePromotionHasOneWinner(t *testing.T) {
	s, _ := accountFixture(t)
	versions := []workflow.Version{releaseFixture(t, s, "lookup"), releaseFixture(t, s, "lookup")}
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for _, v := range versions {
		wg.Add(1)
		go func(id string) { defer wg.Done(); _, err := promote(t, s, id, 0); results <- err }(v.ID)
	}
	wg.Wait()
	close(results)
	success := 0
	for err := range results {
		if err == nil {
			success++
		}
	}
	if success != 1 {
		t.Fatal("expected single revision winner", success)
	}
}
func TestReleaseFailurePreservesSelectionAndChecksEligibility(t *testing.T) {
	s, _ := accountFixture(t)
	v1 := releaseFixture(t, s, "lookup")
	v2 := releaseFixture(t, s, "lookup")
	first, err := promote(t, s, v1.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(s.Workflows.Root, v2.ID, "version.json")
	v2.Validated = false
	storage.WriteJSON(path, v2)
	if _, err = promote(t, s, v2.ID, 1); err == nil {
		t.Fatal("unvalidated promoted")
	}
	v2.Validated = true
	storage.WriteJSON(path, v2)
	s.mu.Lock()
	s.state.Jobs["pending-validation"] = Job{ID: "pending-validation", AccountID: "a", VersionID: v2.ID, State: "needs-approval", Validation: &workflow.Validation{}}
	s.mu.Unlock()
	if _, err = promote(t, s, v2.ID, 1); err == nil || !strings.Contains(err.Error(), "unfinished") {
		t.Fatal(err)
	}
	s.mu.Lock()
	delete(s.state.Jobs, "pending-validation")
	s.mu.Unlock()
	statePath := filepath.Join(s.root, "state.json")
	backup := statePath + ".test-backup"
	if err = os.Rename(statePath, backup); err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(statePath, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err = promote(t, s, v2.ID, 1); err == nil {
		t.Fatal("failed state install reported success")
	}
	got, err := s.resolveWorkflow("a", "lookup")
	if err != nil || got != first {
		t.Fatal("failed commit replaced release", got, err)
	}
	os.Remove(statePath)
	os.Rename(backup, statePath)
	sealed, err := s.Workflows.Get(v2.ID)
	if err != nil || sealed.SealedAt.IsZero() {
		t.Fatal("candidate not safely sealed")
	}
	if _, err = promote(t, s, v2.ID, 1); err != nil {
		t.Fatal("sealed candidate cannot be retried", err)
	}
	sealed.Spec.Description = "changed after release"
	storage.WriteJSON(path, sealed)
	if _, err = s.resolveWorkflow("a", "lookup"); err == nil {
		t.Fatal("changed sealed metadata accepted")
	}
}
func TestReleaseIntegrityLineageAndSelectorRefusals(t *testing.T) {
	s, _ := accountFixture(t)
	v := releaseFixture(t, s, "lookup")
	spec := v.Spec
	spec.Supersedes = v.ID
	spec.Name = "other"
	if _, err := s.Workflows.Create(spec); err == nil {
		t.Fatal("foreign workflow lineage")
	}
	spec.Name = "lookup"
	spec.AccountID = "b"
	if _, err := s.Workflows.Create(spec); err == nil {
		t.Fatal("foreign account lineage")
	}
	spec.AccountID = "a"
	next, err := s.Workflows.Create(spec)
	if err != nil || next.Spec.Supersedes != v.ID {
		t.Fatal(next, err)
	}
	if _, err = s.Call(context.Background(), "owner", "workflow.promote", map[string]any{"account_id": "a", "version_id": v.ID}); err == nil {
		t.Fatal("unguarded promotion")
	}
	for _, args := range []map[string]any{{"account_id": "a", "input": map[string]any{}}, {"account_id": "a", "version_id": v.ID, "workflow_name": "lookup", "input": map[string]any{}}} {
		if _, err = s.Call(context.Background(), "owner", "workflow.run", args); err == nil {
			t.Fatal("ambiguous selector accepted")
		}
	}
	if err = os.WriteFile(filepath.Join(s.Workflows.Root, v.ID, "program"), []byte("tampered"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err = promote(t, s, v.ID, 0); err == nil || !strings.Contains(err.Error(), "integrity") {
		t.Fatal("tampered build promoted", err)
	}
}
