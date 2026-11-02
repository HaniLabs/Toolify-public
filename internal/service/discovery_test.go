package service

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/operation"
)

func TestDiscoveryUsesRedactedScopedResponseEvidence(t *testing.T) {
	s, _ := accountFixture(t)
	add := func(account, kind, rid string, stamp float64, data map[string]any) {
		t.Helper()
		_, err := s.Evidence.Append(evidence.Event{AccountID: account, EnvironmentID: "env-" + account, RunID: "run", ProcessID: 12, RequestID: rid, Kind: kind, Clock: evidence.Clock{Source: "cdp-monotonic", Unit: "seconds", Value: stamp}, Data: data}, []byte(`{"raw_secret":"must-not-appear"}`))
		if err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 11; i++ {
		add("a", "Network.requestWillBeSent", "image", 1, map[string]any{"url": "http://fixture/image", "method": "GET", "resource_type": "Image"})
	}
	add("a", "Network.requestWillBeSent", "first", 2, map[string]any{"url": "http://fixture/select?q=blue", "method": "GET", "resource_type": "Fetch"})
	add("a", "Network.responseReceived", "first", 3, map[string]any{"status": 200})
	add("a", "Network.requestWillBeSent", "second", 4, map[string]any{"url": "http://fixture/result?selection_id=public-selection-123", "method": "GET", "resource_type": "Fetch"})
	add("a", "Network.body", "first", 5, map[string]any{"body": map[string]any{"selection_id": "public-selection-123", "api_token": "hidden-credential"}})
	add("b", "Network.requestWillBeSent", "private", 1, map[string]any{"url": "http://fixture/private", "method": "GET", "resource_type": "Fetch"})
	s.state.Captures["run"] = CaptureRecord{RunID: "run", AccountID: "b", State: "running", Coverage: &evidence.Coverage{Collector: "private-other-account"}}
	result, err := s.Call(context.Background(), "agent", "operations.discover", map[string]any{"account_id": "a", "run_id": "run"})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(result)
	var parsed struct {
		Dependencies []operation.Dependency `json:"dependency_candidates"`
		Events       int                    `json:"events_analyzed"`
	}
	json.Unmarshal(raw, &parsed)
	if len(parsed.Dependencies) != 1 || parsed.Events != 15 || strings.Contains(string(raw), "hidden-credential") || strings.Contains(string(raw), "must-not-appear") || strings.Contains(string(raw), "/private") || strings.Contains(string(raw), "private-other-account") || result.(map[string]any)["capture_active"] == true {
		t.Fatal(string(raw))
	}
	if _, err = s.Call(context.Background(), "unknown", "operations.discover", map[string]any{"account_id": "a", "run_id": "run"}); err == nil {
		t.Fatal("unselected principal read discovery")
	}
}
func TestDiscoveryReportsByteBudget(t *testing.T) {
	s, _ := accountFixture(t)
	for range 3 {
		_, err := s.Evidence.Append(evidence.Event{AccountID: "a", EnvironmentID: "env-a", RunID: "big", RequestID: "x", Kind: "Network.body", Data: map[string]any{"body": strings.Repeat("x", 3<<20)}}, nil)
		if err != nil {
			t.Fatal(err)
		}
	}
	result, err := s.discoverOperations("a", "big")
	if err != nil {
		t.Fatal(err)
	}
	if result["truncated"] != true || result["bytes_analyzed"].(int) > 8<<20 {
		t.Fatal(result)
	}
}
