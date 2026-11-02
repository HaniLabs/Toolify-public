package service

import (
	"encoding/json"
	"regexp"
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/broker"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/interactive"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

func jsonOutcomeFixture() Environment {
	r := broker.Rule{ID: "lookup", URL: "https://example.com/api", Method: "GET", Network: "public", ReadOnly: true, MaxCalls: 1, MaxResponseBytes: 65536, Query: map[string]broker.Parameter{"name": {Required: true, MaxBytes: 100}, "format": {Required: true, MaxBytes: 10}}}
	p := &JSONOutcomePolicy{Endpoint: r.URL, Operation: r.ID, FixedQuery: map[string]string{"format": "json"}, InputQuery: map[string]string{"name": "city"}, Projection: interactive.JSONOutcome{Fields: map[string]interactive.JSONField{"results": {Path: []string{"results"}}}}}
	return Environment{ID: "json-env", Kind: "browser", Origins: []string{"https://example.com"}, HTTPRules: []broker.Rule{r}, JSONOutcome: p}
}

func TestJSONOutcomeQueryBinding(t *testing.T) {
	env := jsonOutcomeFixture()
	if err := validateJSONOutcomeEnvironment(env); err != nil {
		t.Fatal(err)
	}
	input := json.RawMessage(`{"city":"Boston"}`)
	for _, tc := range []struct {
		url  string
		want bool
	}{
		{"https://example.com/api?format=json&name=Boston", true},
		{"https://example.com/api?format=json&name=London", false},
		{"https://example.com/api?format=json&name=Boston&name=London", false},
		{"https://example.com/api?format=json&name=Boston&extra=x", false},
		{"https://example.com/other?format=json&name=Boston", false},
		{"https://example.com/%61pi?format=json&name=Boston", false},
	} {
		if got := matchJSONURL(env.JSONOutcome, tc.url, input, env.HTTPRules); got != tc.want {
			t.Fatalf("%s: got %v", tc.url, got)
		}
	}
	rules, err := boundJSONRules(env.JSONOutcome, input, env.HTTPRules)
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(rules[0].Query["name"].Pattern).MatchString("Boston") || regexp.MustCompile(rules[0].Query["name"].Pattern).MatchString("London") {
		t.Fatal("broker rule not bound to input")
	}
	if _, err = boundJSONRules(env.JSONOutcome, json.RawMessage(`{"city":"Boston","city":"London"}`), env.HTTPRules); err == nil {
		t.Fatal("duplicate input keys accepted")
	}
	env.HTTPRules[0].Query["name"] = broker.Parameter{Required: true, MaxBytes: 100, Pattern: "[0-9]+"}
	if _, err = boundJSONRules(env.JSONOutcome, json.RawMessage(`{"city":"abc123"}`), env.HTTPRules); err == nil {
		t.Fatal("substring match widened original broker query policy")
	}
}

func TestStoredProjectedJSONRejectsDifferentEscapedPath(t *testing.T) {
	s, _ := accountFixture(t)
	env := jsonOutcomeFixture()
	env.JSONOutcome.Endpoint = "https://example.com/api/a/b"
	env.HTTPRules[0].URL = env.JSONOutcome.Endpoint
	created := time.Now().Add(-time.Minute)
	v := workflow.Version{Created: created, Spec: workflow.Spec{Evidence: []string{"discovery/event"}}}
	s.state.Captures["fresh"] = CaptureRecord{RunID: "fresh", AccountID: "a", EnvironmentID: env.ID, State: "completed", BrowserTargetID: "target", Started: created.Add(time.Second)}
	raw, _ := json.Marshal(map[string]any{
		"target_id": "target", "snapshot": map[string]any{"complete": true},
		"page":         map[string]any{"url": "https://example.com/api/a%2Fb?format=json&name=Boston"},
		"content_refs": []any{map[string]any{"name": `{"results":[{"name":"Boston"}]}`, "frame": "main", "visibility": "in_viewport"}},
	})
	ev, err := s.Evidence.Append(evidence.Event{RunID: "fresh", AccountID: "a", EnvironmentID: env.ID, Kind: "action.end", Data: map[string]any{"tool": "get_browser_state", "succeeded": true}}, raw)
	if err != nil {
		t.Fatal(err)
	}
	test := workflow.Validation{Input: json.RawMessage(`{"city":"Boston"}`), Expected: json.RawMessage(`{"results":[{"name":"Boston"}]}`), OutcomeEvidence: "fresh/" + ev.ID}
	if s.matchStoredJSONOutcome("a", env, v, test, env.HTTPRules) {
		t.Fatal("protected observation from a different escaped path was accepted")
	}
}

func TestStoredProjectedJSONRequiresBoundFreshCompleteBrowserEvidence(t *testing.T) {
	s, _ := accountFixture(t)
	env := jsonOutcomeFixture()
	created := time.Now().Add(-time.Minute)
	v := workflow.Version{Created: created, Spec: workflow.Spec{Evidence: []string{"discovery/event"}}}
	input := json.RawMessage(`{"city":"Boston"}`)
	expected := json.RawMessage(`{"results":[{"name":"Boston","value":9007199254740993}]}`)
	record := CaptureRecord{RunID: "fresh", AccountID: "a", EnvironmentID: env.ID, State: "completed", BrowserTargetID: "target", Started: created.Add(time.Second)}
	s.state.Captures["fresh"] = record
	for _, tc := range []struct {
		name, url, target, visibility string
		complete                      bool
		want                          bool
	}{
		{"match", "https://example.com/api?format=json&name=Boston", "target", "in_viewport", true, true},
		{"wrong query", "https://example.com/api?format=json&name=London", "target", "in_viewport", true, false},
		{"wrong target", "https://example.com/api?format=json&name=Boston", "other", "in_viewport", true, false},
		{"offscreen", "https://example.com/api?format=json&name=Boston", "target", "offscreen", true, false},
		{"incomplete", "https://example.com/api?format=json&name=Boston", "target", "in_viewport", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, _ := json.Marshal(map[string]any{"target_id": tc.target, "snapshot": map[string]any{"complete": tc.complete}, "page": map[string]any{"url": tc.url}, "content_refs": []any{map[string]any{"name": `{"results":[{"name":"Boston","value":9007199254740993}],"generationtime_ms":0.1}`, "frame": "main", "visibility": tc.visibility}}})
			ev, err := s.Evidence.Append(evidence.Event{RunID: "fresh", AccountID: "a", EnvironmentID: env.ID, Kind: "action.end", Data: map[string]any{"tool": "get_browser_state", "succeeded": true}}, raw)
			if err != nil {
				t.Fatal(err)
			}
			test := workflow.Validation{Input: input, Expected: expected, OutcomeEvidence: "fresh/" + ev.ID}
			if got := s.matchStoredJSONOutcome("a", env, v, test, env.HTTPRules); got != tc.want {
				t.Fatalf("got %v want %v", got, tc.want)
			}
		})
	}
}
