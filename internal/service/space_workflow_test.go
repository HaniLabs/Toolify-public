package service

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/collector"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/spaces"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

func desktopTestEnv() Environment {
	return Environment{ID: "env", Kind: "linux-space", Space: &spaces.Target{Name: "local:guest", WindowTitle: "Form"}, DesktopPolicy: &DesktopPolicy{MaxCalls: 2, Fields: []DesktopField{{Key: "name", Name: "Name", Role: "text_field"}, {Key: "notes", Name: "Notes", Role: "text_field"}}}}
}
func TestDesktopPolicyAndDelegatedContract(t *testing.T) {
	env := desktopTestEnv()
	if err := validateEnvironment(env); err != nil {
		t.Fatal(err)
	}
	spec := workflow.Spec{Mode: "interactive", Transport: "cua", ReadOnly: true, Operations: []string{desktopReadOperation}, InteractivePolicySHA256: interactivePolicyHash(env)}
	a := Account{Principals: []string{"agent"}, InteractiveOperations: map[string][]string{"agent": {desktopReadOperation}}}
	if err := authorizeInteractive(a, env, "agent", spec); err != nil {
		t.Fatal(err)
	}
	if err := validateInteractiveAccess(a, env); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*workflow.Spec){func(s *workflow.Spec) { s.RequiresAuth = true }, func(s *workflow.Spec) { s.Mode = "application-api" }, func(s *workflow.Spec) { s.Operations = []string{"browser.snapshot"} }, func(s *workflow.Spec) { s.InteractivePolicySHA256 = "wrong" }} {
		bad := spec
		mutate(&bad)
		if authorizeInteractive(a, env, "agent", bad) == nil {
			t.Fatal("invalid authority accepted", bad)
		}
	}
	if authorizeInteractive(a, env, "foreign", spec) == nil {
		t.Fatal("foreign grant")
	}
	changed := desktopTestEnv()
	changed.Space.WindowTitle = "other"
	if authorizeInteractive(a, changed, "agent", spec) == nil {
		t.Fatal("target not bound")
	}
	for _, mutate := range []func(*Environment){func(e *Environment) { e.Kind = "browser" }, func(e *Environment) { e.DesktopPolicy.MaxCalls = 0 }, func(e *Environment) { e.DesktopPolicy.Fields[1].Key = "name" }, func(e *Environment) { e.DesktopPolicy.Fields[1].Name = "Name" }} {
		bad := desktopTestEnv()
		mutate(&bad)
		if validateEnvironment(bad) == nil {
			t.Fatal("invalid policy accepted", bad)
		}
	}
	if len(permissionCatalog(env).Interactive) != 1 || permissionCatalog(env).Interactive[0].ID != desktopReadOperation {
		t.Fatal("missing owner permission option")
	}
}
func TestDesktopProjectionRefusesSelectorEscapeAndAmbiguity(t *testing.T) {
	p := *desktopTestEnv().DesktopPolicy
	base := spaces.Snapshot{ID: "snapshot", Nodes: []spaces.Node{{ID: "n", Name: "Name", Role: "text_field", Value: "live", Bounds: []float64{0, 0, 10, 10}}, {ID: "note", Name: "Notes", Role: "text_field", Value: "", Bounds: []float64{0, 10, 10, 10}}}}
	got, err := projectDesktop(p, base, []string{"notes", "name"})
	if err != nil || !equalJSON(got, []byte(`{"name":"live","notes":""}`)) {
		t.Fatal(string(got), err)
	}
	for _, fields := range [][]string{nil, {"name", "name"}, {"undeclared"}} {
		if _, err = projectDesktop(p, base, fields); err == nil {
			t.Fatal("bad fields accepted", fields)
		}
	}
	for _, mutate := range []func(*spaces.Snapshot){func(s *spaces.Snapshot) { s.Truncated = true }, func(s *spaces.Snapshot) { s.Nodes[0].Bounds = nil }, func(s *spaces.Snapshot) { s.Nodes[0].Value = strings.Repeat("x", 4097) }, func(s *spaces.Snapshot) {
		n := s.Nodes[0]
		n.ID = "duplicate"
		n.Bounds = nil
		s.Nodes = append(s.Nodes, n)
	}, func(s *spaces.Snapshot) { s.Nodes[1].ID = s.Nodes[0].ID }} {
		raw, _ := json.Marshal(base)
		var bad spaces.Snapshot
		json.Unmarshal(raw, &bad)
		mutate(&bad)
		if _, err = projectDesktop(p, bad, []string{"name"}); err == nil {
			t.Fatal("bad tree accepted", bad)
		}
	}
	for _, raw := range []string{`{"fields":["name"],"window":"other"}`, `{"fields":[]}`, `null`, `{"fields":["name"]}{}`} {
		if _, err = desktopReadFields([]byte(raw)); err == nil {
			t.Fatal("bad arguments accepted", raw)
		}
	}
	for _, raw := range []string{`{}`, `null`, `{"name":1}`, `[]`} {
		if _, err = desktopExpectedFields([]byte(raw)); err == nil {
			t.Fatal("bad output accepted", raw)
		}
	}
}
func TestDesktopWorkflowReservationAndFailedPreparation(t *testing.T) {
	s, err := New(t.TempDir(), "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	env := desktopTestEnv()
	a := Account{ID: "a", EnvironmentID: env.ID}
	c := &Capture{ctx: context.Background(), Desktop: &spaces.Client{}, WorkflowOwner: "job", Scope: collector.Scope{RunID: "run", AccountID: "a", EnvironmentID: env.ID}, Actions: 100}
	s.captures["run"] = c
	_, err = s.spaceAction(context.Background(), a.ID, env, map[string]any{"run_id": "run", "tool": "desktop_snapshot"})
	if err == nil || !strings.Contains(err.Error(), "reserved") {
		t.Fatal("direct action bypassed owner", err)
	}
	_, err = s.spaceActionFor(context.Background(), a.ID, env, map[string]any{"run_id": "run", "tool": "desktop_snapshot"}, false, "job")
	if err == nil || !strings.Contains(err.Error(), "budget") {
		t.Fatal("reserved caller not admitted to budget", err)
	}
	delete(s.captures, "run")
	s.leases[env.ID] = "job"
	s.state.Jobs["job"] = Job{ID: "job", AccountID: a.ID}
	if _, err = s.startSpaceCapture(context.Background(), a, env, "wrong-job"); err == nil {
		t.Fatal("foreign lease admitted")
	}
	if _, err = s.startSpaceCapture(context.Background(), a, env, "job"); err == nil {
		t.Fatal("missing runtime admitted")
	}
	if s.leases[env.ID] != "job" || s.state.Jobs["job"].CaptureRunID == "" {
		t.Fatal("failed preparation lost owning job lease or capture link")
	}
	for _, r := range s.state.Captures {
		if r.State != "failed" {
			t.Fatal("preparation not terminal", r)
		}
	}
	delete(s.leases, env.ID)
}
