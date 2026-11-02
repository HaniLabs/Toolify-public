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
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

func macWorkflowEnv() Environment {
	return Environment{ID: "env", Kind: "macos-native", MacOS: &cua.NativeTarget{BundleID: "org.example.Catalog", WindowTitle: "Catalog"}, MacWorkflowPolicy: &MacWorkflowPolicy{Operation: "catalog.lookup", Argument: "query", Input: MacSelector{"Search", "AXTextField"}, Submit: MacSelector{"Lookup", "AXButton"}, Outcome: MacSelector{"Result", "AXStaticText"}, OutcomeArgument: "query", MaxInputBytes: 200, MaxCalls: 1, ReadOnlyAssurance: "Only searches the read-only catalog; no external state changes."}}
}
func TestMacWorkflowPolicyAuthority(t *testing.T) {
	env := macWorkflowEnv()
	if err := validateEnvironment(env); err != nil {
		t.Fatal(err)
	}
	a := Account{Principals: []string{"agent"}, InteractiveOperations: map[string][]string{"agent": {"catalog.lookup"}}}
	spec := workflow.Spec{Mode: "interactive", Transport: "cua", ReadOnly: true, Operations: []string{"catalog.lookup"}, InteractivePolicySHA256: interactivePolicyHash(env)}
	if err := authorizeMacWorkflow(a, env, "agent", spec); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*Environment){func(e *Environment) { e.Kind = "browser" }, func(e *Environment) { e.MacWorkflowPolicy.MaxCalls = 5 }, func(e *Environment) { e.MacWorkflowPolicy.ReadOnlyAssurance = "" }, func(e *Environment) { e.MacWorkflowPolicy.Input.Role = "AXButton" }, func(e *Environment) { e.MacWorkflowPolicy.Outcome = e.MacWorkflowPolicy.Input }} {
		bad := macWorkflowEnv()
		mutate(&bad)
		if validateMacPolicy(bad) == nil {
			t.Fatal("invalid native operation admitted")
		}
	}
	changed := macWorkflowEnv()
	changed.MacWorkflowPolicy.Outcome.Name = "Foreign"
	if authorizeMacWorkflow(a, changed, "agent", spec) == nil {
		t.Fatal("policy replacement reused version authority")
	}
	if authorizeMacWorkflow(a, env, "other", spec) == nil {
		t.Fatal("operation grant bypassed")
	}
	spec.Mode = "application-api"
	spec.Transport = "native"
	if _, err := authorizedWorkflowRules(a, env, "owner", spec); err == nil {
		t.Fatal("UI operation classified as native business API")
	}
}
func TestMacWorkflowProjectionAndArgumentBinding(t *testing.T) {
	p := macWorkflowEnv().MacWorkflowPolicy
	tree := macTree()
	tree.Nodes[0].Value = `{"query":"red","items":[],"total_stock":0}`
	result, err := projectMacJSON(*p, tree)
	if err != nil || !macResultMatchesArgument(*p, result, "red") || macResultMatchesArgument(*p, result, "blue") {
		t.Fatal("argument binding", string(result), err)
	}
	duplicate := tree.Nodes[0]
	duplicate.Token = "s12345678:2"
	duplicate.Frame.W = 0
	tree.Nodes = append(tree.Nodes, duplicate)
	if _, err = projectMacJSON(*p, tree); err == nil {
		t.Fatal("offscreen duplicate did not refuse ambiguity")
	}
	tree.Nodes = tree.Nodes[:1]
	tree.Nodes[0].Value = `{"query":null}`
	if _, err = projectMacJSON(*p, tree); err == nil {
		t.Fatal("missing string echo admitted")
	}
	tree.Nodes[0].Value = `[]`
	if _, err = projectMacJSON(*p, tree); err == nil {
		t.Fatal("non-object outcome admitted")
	}
}
func TestMacWorkflowProtectedEvidenceAndReservation(t *testing.T) {
	s, err := New(t.TempDir(), "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { s.captures = map[string]*Capture{}; s.Close() }()
	env := macWorkflowEnv()
	binding := cua.NativeBinding{BundleID: env.MacOS.BundleID, WindowTitle: "Catalog", PID: 42, WindowID: 7, ProcessIdentity: "42:1:1"}
	c := &Capture{ctx: context.Background(), MacOS: &cua.Native{Binding: binding, Ownership: cua.NativeOwnership{Session: "private-session"}}, Scope: collector.Scope{RunID: "run", AccountID: "a", EnvironmentID: "env"}, WorkflowOwner: "job", LastSnapshot: "s12345678"}
	s.captures["run"] = c
	if _, err = s.macAction(context.Background(), "a", env, map[string]any{"run_id": "run", "tool": "desktop_snapshot", "arguments": map[string]any{}}); err == nil || !strings.Contains(err.Error(), "reserved") {
		t.Fatal("reserved runtime exposed", err)
	}
	tree := macTree()
	raw, _ := json.Marshal(tree)
	links := []evidence.Link{{ActionID: "action"}}
	ui, err := s.Evidence.Append(evidence.Event{AccountID: "a", RunID: "run", EnvironmentID: "env", ProcessID: 42, TargetID: "7", TargetType: "macos-window", SessionID: "private-session", Kind: "desktop.ui", Links: links}, raw)
	if err != nil {
		t.Fatal(err)
	}
	end, err := s.Evidence.Append(evidence.Event{AccountID: "a", RunID: "run", EnvironmentID: "env", ProcessID: 42, TargetID: "7", TargetType: "macos-window", SessionID: "private-session", Kind: "action.end", Links: links, Data: map[string]any{"tool": "desktop_snapshot", "succeeded": true, "snapshot_id": tree.ID, "artifacts": []string{"run/" + ui.ID}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.macWorkflowTree("a", "run", "env", "private-session", binding, end, time.Minute); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*evidence.Event){func(e *evidence.Event) { e.SessionID = "foreign" }, func(e *evidence.Event) { e.ProcessID = 43 }, func(e *evidence.Event) { e.TargetID = "8" }, func(e *evidence.Event) { e.EnvironmentID = "foreign" }, func(e *evidence.Event) { e.Received = time.Now().Add(-time.Hour) }, func(e *evidence.Event) { e.Links = []evidence.Link{{ActionID: "forged"}} }} {
		bad := end
		mutate(&bad)
		if _, err = s.macWorkflowTree("a", "run", "env", "private-session", binding, bad, time.Minute); err == nil {
			t.Fatal("foreign/expired observation admitted")
		}
	}
}
func TestMacWorkflowStartupPreservesAcceptedJobLease(t *testing.T) {
	s, err := New(t.TempDir(), "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.NativeSocket = "/private/unavailable-native.sock"
	s.leases["env"] = "job"
	s.state.Jobs["job"] = Job{ID: "job"}
	_, err = s.startMacCapture(context.Background(), Account{ID: "a"}, macWorkflowEnv(), "job")
	if err == nil || s.leases["env"] != "job" {
		t.Fatal("startup lost job lease", err, s.leases)
	}
	if len(s.captures) != 0 {
		t.Fatal("failed startup leaked runtime")
	}
}

func TestMacWorkflowBrokerRejectsArgumentsBeforeOpeningRuntime(t *testing.T) {
	s, err := New(t.TempDir(), "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	env := macWorkflowEnv()
	refs := []string{}
	var last json.RawMessage
	op := s.macWorkflowOperation(Account{ID: "a"}, env, "missing", "owner", &refs, &last)
	for _, raw := range []string{`{}`, `{"query":null}`, `{"query":"x","extra":"escape"}`, `{"query":"` + strings.Repeat("x", 201) + `"}`, `{"query":"\u0000"}`} {
		if _, err = op.Handle(context.Background(), []byte(raw)); err == nil || !strings.Contains(err.Error(), "declared bounded") {
			t.Fatal("invalid argument was not refused before observing", raw, err)
		}
	}
	if len(refs) != 0 || last != nil {
		t.Fatal("invalid input acquired evidence or output")
	}
}
