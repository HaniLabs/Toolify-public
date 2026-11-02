package service

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

func TestStructuralLinkCapabilityAndToolScope(t *testing.T) {
	s, _ := accountFixture(t)
	result, err := s.Call(context.Background(), "owner", "capabilities", map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	caps := result.(map[string]any)
	if caps["structural_link_outcomes"] == nil {
		t.Fatal("structural outcome capability missing")
	}
	for _, tool := range Tools() {
		if tool.Operation != "capture.action" && tool.Operation != "task.action" {
			continue
		}
		props := tool.InputSchema["properties"].(map[string]any)
		values := props["tool"].(map[string]any)["enum"].([]string)
		has := contains(values, "browser_links")
		if has != (tool.Operation == "capture.action") {
			t.Fatalf("browser_links incorrectly scoped on %s", tool.Operation)
		}
	}
}

func TestStoredLinkOutcomeBindingAndFreshness(t *testing.T) {
	s, _ := accountFixture(t)
	env := Environment{ID: "env", Kind: "browser", Origins: []string{"https://example.com"}, LinkOutcome: &LinkOutcomePolicy{PageURL: "https://example.com/search", Attribute: "data-editable", Value: "headline", Count: 1}}
	strings := []string{"https://example.com/search", "#document", "A", "SPAN", "#text", "href", "/one", "data-editable", "headline", "First", "inline", "visible"}
	nodes := map[string]any{"parentIndex": []int{-1, 0, 1, 2}, "nodeType": []int{9, 1, 1, 3}, "nodeName": []int{1, 2, 3, 4}, "nodeValue": []int{1, 1, 1, 9}, "attributes": [][]int{{}, {5, 6}, {7, 8}, {}}}
	layout := map[string]any{"nodeIndex": []int{1, 2, 3}, "bounds": [][]int{{0, 0, 1, 1}, {0, 0, 1, 1}, {0, 0, 1, 1}}, "styles": [][]int{{10, 11}, {10, 11}, {10, 11}}}
	raw, _ := json.Marshal(map[string]any{"strings": strings, "documents": []any{map[string]any{"documentURL": 0, "baseURL": 0, "nodes": nodes, "layout": layout}}})
	created := time.Now().Add(-time.Minute)
	ev, err := s.Evidence.Append(evidence.Event{RunID: "fresh", AccountID: "a", EnvironmentID: env.ID, TargetID: "target", Kind: "browser.link_outcome", Data: map[string]any{"method": "dom_structural"}}, raw)
	if err != nil {
		t.Fatal(err)
	}
	v := workflow.Version{Created: created, Spec: workflow.Spec{Evidence: []string{"discovery/event"}}}
	base := CaptureRecord{RunID: "fresh", AccountID: "a", EnvironmentID: env.ID, State: "completed", BrowserTargetID: "target", Started: created.Add(time.Second)}
	ref := "fresh/" + ev.ID
	expected := json.RawMessage(`[{"headline":"First","url":"https://example.com/one"}]`)
	for _, tc := range []struct {
		name     string
		record   CaptureRecord
		version  workflow.Version
		expected json.RawMessage
		want     bool
	}{
		{"match", base, v, expected, true},
		{"wrong output", base, v, json.RawMessage(`[{"headline":"First","url":"https://example.com/two"}]`), false},
		{"unfinished", func() CaptureRecord { x := base; x.State = "running"; return x }(), v, expected, false},
		{"wrong target", func() CaptureRecord { x := base; x.BrowserTargetID = "other"; return x }(), v, expected, false},
		{"old capture", func() CaptureRecord { x := base; x.Started = created.Add(-time.Second); return x }(), v, expected, false},
		{"discovery", base, workflow.Version{Created: created, Spec: workflow.Spec{Evidence: []string{"fresh/x"}}}, expected, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s.state.Captures["fresh"] = tc.record
			if got := s.matchStoredLinkOutcome("a", env, tc.version, ref, tc.expected); got != tc.want {
				t.Fatalf("got %v want %v", got, tc.want)
			}
		})
	}
}
