package service

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/collector"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/cua"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/interactive"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

func TestProtectedTextOutcomeBindingAndVisibility(t *testing.T) {
	s, _ := accountFixture(t)
	env := interactiveEnvironment()
	env.InteractivePolicy.TextOutcome = &interactive.TextOutcome{Page: "catalog", Fields: map[string]interactive.TextField{"stock": {Prefix: "Stock: ", Type: "integer"}}}
	env.InteractivePolicy.Pages["other"] = "http://127.0.0.1:7320/other"
	c := &Capture{Scope: collector.Scope{RunID: "fresh", AccountID: "a", EnvironmentID: env.ID}, Browser: &cua.Browser{}}
	c.Browser.TargetID = "target"
	for _, tc := range []struct {
		name, account, target, page, frame, visible, text string
		copies                                            int
		want                                              bool
	}{
		{"match", "a", "target", "http://127.0.0.1:7320/", "main", "in_viewport", "Stock: 12", 1, true},
		{"hidden", "a", "target", "http://127.0.0.1:7320/", "main", "hidden", "Stock: 12", 1, false},
		{"frame", "a", "target", "http://127.0.0.1:7320/", "child", "in_viewport", "Stock: 12", 1, false},
		{"ambiguous", "a", "target", "http://127.0.0.1:7320/", "main", "in_viewport", "Stock: 12", 2, false},
		{"wrongpage", "a", "target", "http://127.0.0.1:7320/other", "main", "in_viewport", "Stock: 12", 1, false},
		{"wrongtarget", "a", "other", "http://127.0.0.1:7320/", "main", "in_viewport", "Stock: 12", 1, false},
		{"wrongaccount", "b", "target", "http://127.0.0.1:7320/", "main", "in_viewport", "Stock: 12", 1, false},
		{"noJSONfallback", "a", "target", "http://127.0.0.1:7320/", "main", "in_viewport", `{"stock":12}`, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nodes := []any{}
			for i := 0; i < tc.copies; i++ {
				nodes = append(nodes, map[string]any{"name": tc.text, "frame": tc.frame, "visibility": tc.visible})
			}
			raw, _ := json.Marshal(map[string]any{"target_id": tc.target, "page": map[string]any{"url": tc.page}, "content_refs": nodes})
			ev, err := s.Evidence.Append(evidence.Event{RunID: "fresh", AccountID: tc.account, EnvironmentID: env.ID, Kind: "action.end", Data: map[string]any{"tool": "get_browser_state", "succeeded": true}}, raw)
			if err != nil {
				t.Fatal(err)
			}
			if got := s.matchInteractiveOutcome("a", env, c, "fresh/"+ev.ID, json.RawMessage(`{"stock":12}`)); got != tc.want {
				t.Fatal("unexpected outcome", got)
			}
		})
	}
	spec := workflow.Spec{Mode: "interactive", Transport: "cua", ReadOnly: true, Operations: []string{"browser.snapshot"}, InteractivePolicySHA256: interactivePolicyHash(env)}
	env.InteractivePolicy.TextOutcome.Fields["stock"] = interactive.TextField{Prefix: "Other: ", Type: "integer"}
	if authorizeInteractive(Account{}, env, "owner", spec) == nil {
		t.Fatal("outcome policy drift accepted")
	}
}

func TestProtectedOutcomeRejectsIncompleteSemanticSnapshot(t *testing.T) {
	s, _ := accountFixture(t)
	env := interactiveEnvironment()
	env.InteractivePolicy.TextOutcome = &interactive.TextOutcome{Page: "catalog", Fields: map[string]interactive.TextField{"stock": {Prefix: "Stock: ", Type: "integer"}}}
	for _, tc := range []struct {
		name     string
		snapshot any
		want     bool
	}{
		{"complete", map[string]any{"complete": true}, true},
		{"truncated", map[string]any{"complete": false}, false},
		{"malformed", map[string]any{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, _ := json.Marshal(map[string]any{"target_id": "target", "page": map[string]any{"url": "http://127.0.0.1:7320/"}, "snapshot": tc.snapshot, "content_refs": []any{map[string]any{"name": "Stock: 12", "frame": "main", "visibility": "in_viewport"}}})
			ev, err := s.Evidence.Append(evidence.Event{RunID: "fresh", AccountID: "a", EnvironmentID: env.ID, Kind: "action.end", Data: map[string]any{"tool": "get_browser_state", "succeeded": true}}, raw)
			if err != nil {
				t.Fatal(err)
			}
			if got := s.matchProtectedBrowserOutcome("a", env, "fresh/"+ev.ID, "target", json.RawMessage(`{"stock":12}`)); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestHTTPTextOutcomeRequiresCompletedBoundCapture(t *testing.T) {
	s, _ := accountFixture(t)
	env := interactiveEnvironment()
	env.InteractivePolicy.TextOutcome = &interactive.TextOutcome{Page: "catalog", Fields: map[string]interactive.TextField{"stock": {Prefix: "Stock: ", Type: "integer"}}}
	raw := []byte(`{"target_id":"target","page":{"url":"http://127.0.0.1:7320/"},"content_refs":[{"name":"Stock: 12","frame":"main","visibility":"in_viewport"}]}`)
	ev, err := s.Evidence.Append(evidence.Event{RunID: "fresh", AccountID: "a", EnvironmentID: env.ID, Kind: "action.end", Data: map[string]any{"tool": "get_browser_state", "succeeded": true}}, raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		state, target, account, env, cleanup string
		want                                 bool
	}{
		{"completed", "target", "a", env.ID, "", true},
		{"running", "target", "a", env.ID, "", false},
		{"interrupted", "target", "a", env.ID, "", false},
		{"completed", "other", "a", env.ID, "", false},
		{"completed", "", "a", env.ID, "", false},
		{"completed", "target", "b", env.ID, "", false},
		{"completed", "target", "a", "other", "", false},
		{"completed", "target", "a", env.ID, "unverified", false},
	} {
		s.state.Captures["fresh"] = CaptureRecord{RunID: "fresh", AccountID: tc.account, EnvironmentID: tc.env, State: tc.state, BrowserTargetID: tc.target, CleanupError: tc.cleanup}
		if got := s.matchStoredBrowserOutcome("a", env, "fresh/"+ev.ID, json.RawMessage(`{"stock":12}`)); got != tc.want {
			t.Fatal(tc, got)
		}
	}
}

func TestHTTPTextOutcomeRequiresProtectedArtifactGrant(t *testing.T) {
	s, _ := accountFixture(t)
	env := interactiveEnvironment()
	env.InteractivePolicy.TextOutcome = &interactive.TextOutcome{Page: "catalog", Fields: map[string]interactive.TextField{"stock": {Prefix: "Stock: ", Type: "integer"}}}
	s.state.Environments[env.ID] = env
	s.state.Accounts["a"] = Account{ID: "a", EnvironmentID: env.ID, State: "active", Principals: []string{"agent"}, Grants: map[string][]string{"agent": {"workflow.validate"}}}
	v, err := s.Workflows.Create(workflow.Spec{Name: "text-http", AccountID: "a", Mode: "http", ReadOnly: true, TimeoutSeconds: 5, AllowedOrigins: env.Origins, Evidence: []string{"discovery/event"}, Source: "package main;func main(){}"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Call(context.Background(), "agent", "workflow.validate", map[string]any{"account_id": "a", "version_id": v.ID, "cases": []any{}}); err == nil || !strings.Contains(err.Error(), "evidence.artifact") {
		t.Fatal("protected text grant bypassed", err)
	}
}

func TestTaskTextOutcomeRequiresProtectedArtifactGrant(t *testing.T) {
	s, _ := accountFixture(t)
	env := interactiveEnvironment()
	env.InteractivePolicy.TextOutcome = &interactive.TextOutcome{Page: "catalog", Fields: map[string]interactive.TextField{"stock": {Prefix: "Stock: ", Type: "integer"}}}
	s.state.Environments[env.ID] = env
	s.state.Accounts["a"] = Account{ID: "a", EnvironmentID: env.ID, State: "active", Principals: []string{"agent"}, Grants: map[string][]string{"agent": {"task.complete"}}}
	if _, err := s.Call(context.Background(), "agent", "task.complete", map[string]any{"account_id": "a", "task_id": "unavailable", "outcome_evidence": "run/event"}); err == nil || !strings.Contains(err.Error(), "evidence.artifact") {
		t.Fatal("task protected text grant bypassed", err)
	}
}

func TestHTTPJSONOutcomeUsesProtectedCompletedVisibleTarget(t *testing.T) {
	s, _ := accountFixture(t)
	env := Environment{ID: "env", Kind: "browser", Origins: []string{"https://api.example.test"}}
	for _, tc := range []struct {
		name, target, url, frame, visible, state, account string
		rawMatch                                          bool
		copies                                            int
		want                                              bool
	}{
		{"valid", "target", "https://api.example.test/rates", "main", "in_viewport", "completed", "a", true, 1, true},
		{"metadata only", "target", "https://api.example.test/rates", "main", "in_viewport", "completed", "a", false, 1, false},
		{"wrong target", "foreign", "https://api.example.test/rates", "main", "in_viewport", "completed", "a", true, 1, false},
		{"wrong origin", "target", "https://foreign.test/rates", "main", "in_viewport", "completed", "a", true, 1, false},
		{"child frame", "target", "https://api.example.test/rates", "child", "in_viewport", "completed", "a", true, 1, false},
		{"hidden", "target", "https://api.example.test/rates", "main", "hidden", "completed", "a", true, 1, false},
		{"duplicate", "target", "https://api.example.test/rates", "main", "in_viewport", "completed", "a", true, 2, false},
		{"live capture", "target", "https://api.example.test/rates", "main", "in_viewport", "running", "a", true, 1, false},
		{"foreign account", "target", "https://api.example.test/rates", "main", "in_viewport", "completed", "b", true, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			text := `[{"rate":1.25}]`
			if !tc.rawMatch {
				text = `[{"rate":99}]`
			}
			nodes := []any{}
			for i := 0; i < tc.copies; i++ {
				nodes = append(nodes, map[string]any{"name": text, "frame": tc.frame, "visibility": tc.visible})
			}
			raw, _ := json.Marshal(map[string]any{"target_id": tc.target, "page": map[string]any{"url": tc.url}, "content_refs": nodes})
			ev, e := s.Evidence.Append(evidence.Event{RunID: "fresh", AccountID: tc.account, EnvironmentID: env.ID, Kind: "action.end", Data: map[string]any{"tool": "get_browser_state", "succeeded": true, "result": map[string]any{"name": `[{"rate":1.25}]`}}}, raw)
			if e != nil {
				t.Fatal(e)
			}
			s.state.Captures["fresh"] = CaptureRecord{RunID: "fresh", AccountID: "a", EnvironmentID: env.ID, State: tc.state, BrowserTargetID: "target"}
			if got := s.matchStoredBrowserOutcome("a", env, "fresh/"+ev.ID, json.RawMessage(`[{"rate":1.25}]`)); got != tc.want {
				t.Fatal(tc.name, got)
			}
		})
	}
}

func TestProtectedListCountCannotBeSatisfiedByHiddenOrForeignRows(t *testing.T) {
	s, _ := accountFixture(t)
	env := interactiveEnvironment()
	env.InteractivePolicy.TextOutcome = &interactive.TextOutcome{Page: "catalog", Fields: map[string]interactive.TextField{
		"count": {Prefix: "Count: ", Type: "integer"}, "names": {Prefix: "Name: ", Type: "text_list", CountField: "count", MaxItems: 10},
	}}
	c := &Capture{Scope: collector.Scope{RunID: "fresh", AccountID: "a", EnvironmentID: env.ID}, Browser: &cua.Browser{}}
	c.Browser.TargetID = "target"
	for _, tc := range []struct {
		frame, visibility string
		want              bool
	}{{"main", "in_viewport", true}, {"main", "hidden", false}, {"child", "in_viewport", false}, {"main", "offscreen", false}} {
		raw, _ := json.Marshal(map[string]any{"target_id": "target", "page": map[string]any{"url": "http://127.0.0.1:7320/"}, "content_refs": []any{
			map[string]any{"name": "Count: 2", "frame": "main", "visibility": "in_viewport"},
			map[string]any{"name": "Name: blue", "frame": "main", "visibility": "in_viewport"},
			map[string]any{"name": "Name: green", "frame": tc.frame, "visibility": tc.visibility},
		}})
		ev, err := s.Evidence.Append(evidence.Event{RunID: "fresh", AccountID: "a", EnvironmentID: env.ID, Kind: "action.end", Data: map[string]any{"tool": "get_browser_state", "succeeded": true}}, raw)
		if err != nil {
			t.Fatal(err)
		}
		ref := "fresh/" + ev.ID
		if got := s.matchInteractiveOutcome("a", env, c, ref, json.RawMessage(`{"count":2,"names":["blue","green"]}`)); got != tc.want {
			t.Fatal(tc, got)
		}
		if s.matchInteractiveOutcome("a", env, c, ref, json.RawMessage(`{"count":2,"names":["green","blue"]}`)) {
			t.Fatal("reordered list accepted")
		}
	}
}
