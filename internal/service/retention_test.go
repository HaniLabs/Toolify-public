package service

import (
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

func TestRetentionProtectsLiveRunsSessionsAndWorkflowProvenance(t *testing.T) {
	s, e := New(t.TempDir(), "go", "cua")
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	for _, run := range []string{"expired", "active", "uncertain-native", "auth", "referenced", "native-job", "interactive-job", "hybrid-job", "recovery-job", "other-account"} {
		account := "a"
		if run == "other-account" {
			account = "b"
		}
		if _, e = s.Evidence.Append(evidence.Event{RunID: run, AccountID: account, EnvironmentID: "env"}, []byte("private")); e != nil {
			t.Fatal(e)
		}
	}
	future := time.Now().Add(48 * time.Hour)
	s.state.Captures["active"] = CaptureRecord{RunID: "active", AccountID: "a", State: "running"}
	s.state.Captures["uncertain-native"] = CaptureRecord{RunID: "uncertain-native", AccountID: "a", State: "interrupted", CleanupError: "daemon session uncertain"}
	s.state.Sessions["a"] = SessionRef{RunID: "auth", Expires: future.Add(time.Hour)}
	_, e = s.Workflows.Create(workflow.Spec{Name: "keep", AccountID: "a", Mode: "http", ReadOnly: true, TimeoutSeconds: 1, AllowedOrigins: []string{"http://127.0.0.1:7320"}, Evidence: []string{"referenced/event"}, Source: "package main\nfunc main(){}"})
	if e != nil {
		t.Fatal(e)
	}
	s.state.Jobs["native-job"] = Job{AccountID: "a", Result: &workflow.Result{NativeEvidence: []string{"native-job/event"}}}
	s.state.Jobs["recovery-job"] = Job{AccountID: "a", CaptureRunID: "recovery-job"}
	s.state.Jobs["interactive-job"] = Job{AccountID: "a", Result: &workflow.Result{InteractiveEvidence: []string{"interactive-job/event"}}}
	s.state.Jobs["hybrid-job"] = Job{AccountID: "a", Result: &workflow.Result{HybridEvidence: []string{"hybrid-job/event"}}}
	s.state.Retention["a"] = RetentionPolicy{Days: 1, Enabled: true, ProtectWorkflowEvidence: true}
	report, e := s.prune("a", future)
	if e != nil {
		t.Fatal(e)
	}
	if len(report.Deleted) != 1 || report.Deleted[0] != "expired" {
		t.Fatalf("unsafe deletion: %+v", report)
	}
	if len(evidenceRowsTest(t, s.Evidence, "b", evidence.Query{})) != 1 {
		t.Fatal("deleted another account")
	}
	for _, run := range []string{"active", "uncertain-native", "auth", "referenced", "native-job", "interactive-job", "hybrid-job", "recovery-job"} {
		if len(evidenceRowsTest(t, s.Evidence, "a", evidence.Query{RunID: run})) != 1 {
			t.Fatal("deleted protected run", run)
		}
	}
}
func TestRetentionDefaultPreservesProvenance(t *testing.T) {
	s, _ := New(t.TempDir(), "go", "cua")
	defer s.Close()
	v, e := s.retention("a", "retention.put", map[string]any{"days": 30, "enabled": true})
	if e != nil || !v.(RetentionPolicy).ProtectWorkflowEvidence {
		t.Fatal("unsafe default", e)
	}
	if _, e = s.retention("a", "retention.put", map[string]any{"days": 0, "enabled": true}); e == nil {
		t.Fatal("unbounded deletion policy accepted")
	}
}

func TestRetentionWaitsForInFlightProvenancePublication(t *testing.T) {
	s, err := New(t.TempDir(), "go", "cua")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	_, err = s.Evidence.Append(evidence.Event{RunID: "discovery", AccountID: "a", EnvironmentID: "env"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.state.Retention["a"] = RetentionPolicy{Days: 1, Enabled: true, ProtectWorkflowEvidence: true}
	// A workflow API call holds this lease from evidence lookup through publication.
	s.provenance.RLock()
	started := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		close(started)
		_, err := s.prune("a", time.Now().Add(48*time.Hour))
		done <- err
	}()
	<-started
	select {
	case err := <-done:
		s.provenance.RUnlock()
		t.Fatalf("prune crossed in-flight publication: %v", err)
	case <-time.After(30 * time.Millisecond):
	}
	_, err = s.Workflows.Create(workflow.Spec{Name: "concurrent", AccountID: "a", Mode: "http", ReadOnly: true, TimeoutSeconds: 1, AllowedOrigins: []string{"http://127.0.0.1:7320"}, Evidence: []string{"discovery/event"}, Source: "package main\nfunc main(){}"})
	s.provenance.RUnlock()
	if err != nil {
		t.Fatal(err)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	if len(evidenceRowsTest(t, s.Evidence, "a", evidence.Query{RunID: "discovery"})) != 1 {
		t.Fatal("newly referenced discovery evidence was pruned")
	}
}
