package service

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/collector"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/cua"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/interactive"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

func interactiveEnvironment() Environment {
	return Environment{ID: "ui", Kind: "browser", Origins: []string{"http://127.0.0.1:7320"}, InteractivePolicy: &interactive.Policy{ReadOnlyAssurance: true, ReadPage: true, Pages: map[string]string{"catalog": "http://127.0.0.1:7320/"}, Controls: map[string]interactive.Control{"query": {Page: "catalog", Role: "textbox", Name: "Search products", Action: "type"}}, MaxCalls: 24, MaxTextBytes: 200}}
}
func TestInteractivePolicyAndDelegatedAuthority(t *testing.T) {
	env := interactiveEnvironment()
	spec := workflow.Spec{Mode: "interactive", Transport: "cua", ReadOnly: true, Operations: []string{"browser.snapshot"}, InteractivePolicySHA256: interactivePolicyHash(env)}
	a := Account{Principals: []string{"agent"}}
	if err := authorizeInteractive(a, env, "agent", spec); err == nil {
		t.Fatal("missing UI grant accepted")
	}
	a.InteractiveOperations = map[string][]string{"agent": {"browser.snapshot"}}
	if err := authorizeInteractive(a, env, "agent", spec); err != nil {
		t.Fatal(err)
	}
	env.InteractivePolicy.MaxCalls++
	if err := authorizeInteractive(a, env, "owner", spec); err == nil {
		t.Fatal("policy drift accepted")
	}
	env = interactiveEnvironment()
	env.InteractivePolicy.Pages["catalog"] = "http://127.0.0.1:7321/"
	if validateInteractiveEnvironment(env) == nil {
		t.Fatal("foreign origin accepted")
	}
	env = interactiveEnvironment()
	env.Kind = "android-emulator"
	if validateInteractiveEnvironment(env) == nil {
		t.Fatal("native UI policy accepted")
	}
	env = interactiveEnvironment()
	a.InteractiveOperations["agent"] = []string{"browser.snapshot", "browser.snapshot"}
	if validateInteractiveAccess(a, env) == nil {
		t.Fatal("duplicate grant accepted")
	}
	var policy interactive.Policy
	if json.Unmarshal([]byte(`{"read_only_assurance":true,"unknown":true}`), &policy) == nil {
		t.Fatal("unknown policy authority ignored")
	}
	if json.Unmarshal([]byte(`{"controls":{"x":{"page":"catalog","role":"button","name":"x","action":"click","url":"http://evil/"}}}`), &policy) == nil {
		t.Fatal("unknown control authority ignored")
	}
}
func TestInteractiveProductAdmissionAndRevocation(t *testing.T) {
	s, _ := accountFixture(t)
	ctx := context.Background()
	args := map[string]any{"account_id": "a", "name": "interactive", "mode": "interactive", "transport": "cua", "operations": []string{"browser.snapshot"}, "read_only": true, "timeout_seconds": 10, "evidence": []string{"run/event"}, "source": "package main;func main(){}"}
	if _, err := s.Call(ctx, "owner", "workflow.create", args); err == nil {
		t.Fatal("missing environment policy accepted")
	}
	env := interactiveEnvironment()
	if _, err := s.Call(ctx, "owner", "environment.put", mustMap(t, env)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Call(ctx, "owner", "account.put", map[string]any{"id": "ui", "environment_id": "ui", "principals": []string{"agent"}, "grants": map[string][]string{"agent": {"workflow.create", "workflow.run", "workflow.validate"}}, "interactive_operations": map[string][]string{"agent": {"browser.snapshot"}}}); err != nil {
		t.Fatal(err)
	}
	ev, err := s.Evidence.Append(evidence.Event{RunID: "discovery", AccountID: "ui", EnvironmentID: "ui", Kind: "action.end"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	args["account_id"] = "ui"
	args["evidence"] = []string{"discovery/" + ev.ID}
	value, err := s.Call(ctx, "agent", "workflow.create", args)
	if err != nil {
		t.Fatal(err)
	}
	v := value.(workflow.Version)
	if v.Spec.InteractivePolicySHA256 != interactivePolicyHash(env) {
		t.Fatal("policy not bound")
	}
	if _, err = s.Call(ctx, "agent", "workflow.run", map[string]any{"account_id": "ui", "version_id": v.ID, "input": map[string]any{}}); err == nil || !strings.Contains(err.Error(), "built and validated") {
		t.Fatal("unvalidated execution admitted", err)
	}
	if len(s.state.Captures) != 0 {
		t.Fatal("refusal launched browser")
	}
	if _, err = s.Call(ctx, "agent", "workflow.validate", map[string]any{"account_id": "ui", "version_id": v.ID, "cases": []any{}}); err == nil || !strings.Contains(err.Error(), "evidence.artifact") {
		t.Fatal("protected UI grant bypassed", err)
	}
	// A stale schedule must recheck UI grants even if its revision still matches.
	a := s.state.Accounts["ui"]
	a.InteractiveOperations = nil
	s.state.Accounts["ui"] = a
	s.state.Schedules["stale-ui"] = Schedule{ID: "stale-ui", AccountID: "ui", Principal: "agent", AccountRevision: a.Revision, VersionID: v.ID, Enabled: true, Next: time.Now().Add(-time.Second), Input: json.RawMessage(`{}`)}
	s.Tick(ctx, time.Now())
	if !strings.Contains(s.state.Schedules["stale-ui"].LastError, "not granted") || len(s.state.Jobs) != 0 {
		t.Fatal("schedule bypassed UI authority")
	}
	a.InteractiveOperations = map[string][]string{"agent": {"browser.snapshot"}}
	s.state.Accounts["ui"] = a
	if _, err = s.Call(ctx, "owner", "account.revoke", map[string]any{"account_id": "ui", "principal": "agent"}); err != nil {
		t.Fatal(err)
	}
	if len(s.state.Accounts["ui"].InteractiveOperations) != 0 {
		t.Fatal("revocation retained UI grant")
	}
}
func mustMap(t *testing.T, v any) map[string]any {
	t.Helper()
	raw, _ := json.Marshal(v)
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}
func TestInteractiveOutcomeRequiresProtectedBoundVisibleSnapshot(t *testing.T) {
	s, _ := accountFixture(t)
	env := interactiveEnvironment()
	c := &Capture{Scope: collector.Scope{RunID: "fresh", AccountID: "a", EnvironmentID: env.ID}, Browser: &cua.Browser{}}
	c.Browser.TargetID = "target"
	expected := json.RawMessage(`{"value":7}`)
	for _, tc := range []struct {
		name, account, target, page, frame, visibility string
		count                                          int
		want                                           bool
	}{
		{"match", "a", "target", "http://127.0.0.1:7320/", "main", "in_viewport", 1, true},
		{"foreign account", "b", "target", "http://127.0.0.1:7320/", "main", "in_viewport", 1, false},
		{"foreign target", "a", "other", "http://127.0.0.1:7320/", "main", "in_viewport", 1, false},
		{"foreign page", "a", "target", "http://127.0.0.1:7320/private", "main", "in_viewport", 1, false},
		{"child frame", "a", "target", "http://127.0.0.1:7320/", "child", "in_viewport", 1, false},
		{"hidden", "a", "target", "http://127.0.0.1:7320/", "main", "hidden", 1, false},
		{"ambiguous", "a", "target", "http://127.0.0.1:7320/", "main", "in_viewport", 2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nodes := []any{}
			for i := 0; i < tc.count; i++ {
				nodes = append(nodes, map[string]any{"name": string(expected), "frame": tc.frame, "visibility": tc.visibility})
			}
			raw, _ := json.Marshal(map[string]any{"target_id": tc.target, "page": map[string]any{"url": tc.page}, "content_refs": nodes})
			ev, err := s.Evidence.Append(evidence.Event{RunID: "fresh", AccountID: tc.account, EnvironmentID: env.ID, Kind: "action.end", Data: map[string]any{"tool": "get_browser_state", "succeeded": true}}, raw)
			if err != nil {
				t.Fatal(err)
			}
			if got := s.matchInteractiveOutcome("a", env, c, "fresh/"+ev.ID, expected); got != tc.want {
				t.Fatalf("got %v want %v", got, tc.want)
			}
		})
	}
	c.WorkflowOwner = "job"
	s.captures["fresh"] = c
	if _, err := s.actionFor(context.Background(), "a", env, map[string]any{"run_id": "fresh", "tool": "get_browser_state"}, ""); err == nil || !strings.Contains(err.Error(), "reserved") {
		t.Fatal("concurrent capture action accepted", err)
	}
	delete(s.captures, "fresh")
}
