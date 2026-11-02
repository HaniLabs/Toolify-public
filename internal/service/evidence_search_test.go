package service

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

func TestEvidenceSearchIncludesScopedCoverageAndPendingState(t *testing.T) {
	s, err := New(t.TempDir(), "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	for _, item := range []struct {
		op   string
		args map[string]any
	}{
		{"environment.put", map[string]any{"id": "env", "kind": "browser", "origins": []string{"https://example.test"}}},
		{"account.put", map[string]any{"id": "a", "environment_id": "env", "principals": []string{"reader"}}},
	} {
		if _, err = s.Call(ctx, "owner", item.op, item.args); err != nil {
			t.Fatal(err)
		}
	}
	coverage := &evidence.Coverage{Collector: "test", Modules: map[string]string{"module": "partial"}, Missing: map[string]uint64{"gap": 7}, Limitations: []string{"no helper request attribution"}}
	s.state.Captures["run"] = CaptureRecord{RunID: "run", AccountID: "a", State: "completed", Coverage: coverage}
	s.state.Captures["live"] = CaptureRecord{RunID: "live", AccountID: "a", State: "running"}
	s.state.Captures["crashed"] = CaptureRecord{RunID: "crashed", AccountID: "a", State: "interrupted"}
	s.state.Captures["foreign"] = CaptureRecord{RunID: "foreign", AccountID: "b", State: "completed", Coverage: coverage}
	if _, err = s.Evidence.Append(evidence.Event{RunID: "run", AccountID: "a", EnvironmentID: "env", Kind: "request"}, nil); err != nil {
		t.Fatal(err)
	}
	search := func(run string) map[string]any {
		t.Helper()
		result, err := s.Call(ctx, "reader", "evidence.search", map[string]any{"account_id": "a", "run_id": run, "kind": "no-match"})
		if err != nil {
			t.Fatal(err)
		}
		return result.(map[string]any)
	}
	result := search("run")
	if len(result["events"].([]evidence.Event)) != 0 {
		t.Fatal("filter bypass")
	}
	rows := result["run_coverage"].([]map[string]any)
	if len(rows) != 1 || rows[0]["status"] != "reported" || rows[0]["state"] != "completed" {
		t.Fatal(rows)
	}
	public := rows[0]["coverage"].(map[string]any)
	if public["missing"].(map[string]any)["gap"] != float64(7) {
		t.Fatal(public)
	}
	public["modules"].(map[string]any)["module"] = "mutated"
	if coverage.Modules["module"] != "partial" {
		t.Fatal("caller changed durable coverage")
	}
	if search("live")["run_coverage"].([]map[string]any)[0]["status"] != "pending" {
		t.Fatal("live coverage treated as complete")
	}
	if search("crashed")["run_coverage"].([]map[string]any)[0]["status"] != "unavailable" {
		t.Fatal("missing crash coverage hidden")
	}
	for _, run := range []string{"unknown", "foreign"} {
		if len(search(run)["run_coverage"].([]map[string]any)) != 0 {
			t.Fatal("unavailable run disclosed", run)
		}
	}
	if _, err = s.Call(ctx, "outsider", "evidence.search", map[string]any{"account_id": "a", "run_id": "run"}); err == nil {
		t.Fatal("foreign principal admitted")
	}
}

func TestEvidenceCoverageContextBoundsAndRestart(t *testing.T) {
	root := t.TempDir()
	s, err := New(root, "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { s.Close() }()
	for i := 0; i < 10; i++ {
		run := fmt.Sprintf("run%d", i)
		s.state.Captures[run] = CaptureRecord{RunID: run, AccountID: "a", State: "completed", Coverage: &evidence.Coverage{Collector: "test", Limitations: []string{"sampling gaps"}}}
		if _, err = s.Evidence.Append(evidence.Event{RunID: run, AccountID: "a", EnvironmentID: "env", Kind: "request"}, nil); err != nil {
			t.Fatal(err)
		}
	}
	result := searchEvidenceTest(t, s, "a", evidence.Query{})
	if len(result["run_coverage"].([]map[string]any)) != 8 || result["coverage_context"].(map[string]any)["omitted_runs"] != 2 {
		t.Fatal(result)
	}
	s.state.Captures["large"] = CaptureRecord{RunID: "large", AccountID: "a", State: "failed", Coverage: &evidence.Coverage{Events: 42, Dropped: 3, Limitations: []string{strings.Repeat("x", searchCoverageBytes)}}}
	large := searchEvidenceTest(t, s, "a", evidence.Query{RunID: "large"})["run_coverage"].([]map[string]any)[0]
	if large["status"] != "omitted_size_limit" || large["coverage"] != nil || large["event_count"] != 42 || large["dropped_count"] != 3 {
		t.Fatal(large)
	}
	if err = s.save(); err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = New(root, "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	restored := searchEvidenceTest(t, s, "a", evidence.Query{RunID: "run9", After: 999})["run_coverage"].([]map[string]any)
	if len(restored) != 1 || restored[0]["status"] != "reported" {
		t.Fatal(restored)
	}
}

func searchEvidenceTest(t *testing.T, s *Service, account string, q evidence.Query) map[string]any {
	t.Helper()
	result, err := s.searchEvidence(context.Background(), account, q)
	if err != nil {
		t.Fatal(err)
	}
	return result.(map[string]any)
}

func evidenceRowsTest(t *testing.T, store *evidence.Store, account string, q evidence.Query) []evidence.Event {
	t.Helper()
	rows, err := store.Search(account, q)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func TestJournalFailureRefusesPublicSearchAndDiscovery(t *testing.T) {
	root := t.TempDir()
	s, err := New(root, "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	for _, item := range []struct {
		op   string
		args map[string]any
	}{
		{"environment.put", map[string]any{"id": "env", "kind": "browser", "origins": []string{"https://example.test"}}},
		{"account.put", map[string]any{"id": "a", "environment_id": "env"}},
	} {
		if _, err = s.Call(ctx, "owner", item.op, item.args); err != nil {
			t.Fatal(err)
		}
	}
	event, err := s.Evidence.Append(evidence.Event{AccountID: "a", EnvironmentID: "env", RunID: "run", Kind: "request"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(filepath.Join(root, "evidence", "events.jsonl")); err != nil {
		t.Fatal(err)
	}
	for _, op := range []string{"evidence.search", "operations.discover"} {
		if _, err = s.Call(ctx, "owner", op, map[string]any{"account_id": "a", "run_id": "run", "kind": "never-observed"}); err == nil {
			t.Fatalf("%s accepted missing journal as empty history", op)
		}
	}
	if _, found := s.findEvent("a", "run", event.ID); found {
		t.Fatal("missing journal accepted as protected observation")
	}
}
