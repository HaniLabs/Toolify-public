package service

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

func compareFixture(t *testing.T) (*Service, string) {
	s, root := accountFixture(t)
	for _, run := range []string{"one", "two"} {
		s.state.Captures[run] = CaptureRecord{RunID: run, AccountID: "a", EnvironmentID: "env-a", State: "completed", Coverage: &evidence.Coverage{Collector: "synthetic", Limitations: []string{"fixture"}}}
		_, err := s.Evidence.Append(evidence.Event{AccountID: "a", EnvironmentID: "env-a", RunID: run, Kind: "Network.requestWillBeSent", Data: map[string]any{"method": "GET", "resource_type": "Fetch", "url": "http://fixture/items?q=" + run}}, nil)
		if err != nil {
			t.Fatal(err)
		}
	}
	return s, root
}
func TestCompareServiceScopeCoverageAndGrant(t *testing.T) {
	s, _ := compareFixture(t)
	args := map[string]any{"account_id": "a", "run_ids": []string{"one", "two"}}
	result, err := s.Call(context.Background(), "agent", "operations.compare", args)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(result)
	if !strings.Contains(string(raw), "differs_between_captures") || !strings.Contains(string(raw), "synthetic") {
		t.Fatal(string(raw))
	}
	for _, principal := range []string{"unknown", "other"} {
		if _, err = s.Call(context.Background(), principal, "operations.compare", args); err == nil {
			t.Fatal("foreign principal")
		}
	}
	for _, runs := range [][]string{{"one"}, {"one", "one"}, {"one", "unknown"}, {"one", "two", "one", "two", "one"}} {
		if _, err = s.Call(context.Background(), "owner", "operations.compare", map[string]any{"account_id": "a", "run_ids": runs}); err == nil {
			t.Fatal("invalid runs", runs)
		}
	}
	a := s.state.Accounts["a"]
	a.Grants = map[string][]string{"agent": {"operations.discover"}}
	s.state.Accounts["a"] = a
	if _, err = s.Call(context.Background(), "agent", "operations.compare", args); err == nil {
		t.Fatal("explicit grants bypassed")
	}
	c := s.state.Captures["two"]
	c.AccountID = "b"
	s.state.Captures["two"] = c
	if _, err = s.Call(context.Background(), "owner", "operations.compare", args); err == nil {
		t.Fatal("foreign capture admitted")
	}
	c.AccountID = "a"
	c.State = "running"
	s.state.Captures["two"] = c
	if _, err = s.Call(context.Background(), "owner", "operations.compare", args); err == nil {
		t.Fatal("active capture admitted")
	}
}
func TestCompareServicePartialReadCancellationAndMissingJournal(t *testing.T) {
	s, root := compareFixture(t)
	args := map[string]any{"account_id": "a", "run_ids": []string{"one", "two"}}
	_, err := s.Evidence.Append(evidence.Event{AccountID: "a", EnvironmentID: "env-a", RunID: "two", Kind: "Network.body", Data: map[string]any{"body": strings.Repeat("x", 3<<20)}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	result, err := s.Call(context.Background(), "owner", "operations.compare", args)
	if err != nil || result.(map[string]any)["truncated"] != true {
		t.Fatal(result, err)
	}
	runs := result.(map[string]any)["runs"].([]map[string]any)
	if runs[1]["read_truncated"] != true || runs[1]["bytes_analyzed"].(int) > 2<<20 {
		t.Fatal(runs)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err = s.Call(ctx, "owner", "operations.compare", args); err == nil {
		t.Fatal("ignored cancellation")
	}
	if err = os.Remove(filepath.Join(root, "evidence", "events.jsonl")); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Call(context.Background(), "owner", "operations.compare", args); err == nil {
		t.Fatal("missing journal became empty comparison")
	}
}
