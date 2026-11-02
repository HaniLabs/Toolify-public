package service

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/appleevents"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/cua"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

func appleEnv() Environment {
	return Environment{ID: "env", Kind: "macos-native", MacOS: &cua.NativeTarget{BundleID: "org.example.Catalog", WindowTitle: "Catalog"}, NativeOperations: []string{"catalog.lookup"}, AppleEventPolicy: &AppleEventPolicy{Operation: "catalog.lookup", Argument: "query", Method: appleevents.Method{EventClass: "WFLW", EventID: "look", MaxInputBytes: 200, MaxReplyBytes: 65536, ReadOnlyAssurance: "Owner verifies this method only reads the static catalog."}, Outcome: MacSelector{Name: "Result", Role: "AXStaticText"}, OutcomeArgument: "query"}}
}
func TestAppleEventAuthorityAndPolicyIsolation(t *testing.T) {
	env := appleEnv()
	a := Account{ID: "a", Principals: []string{"agent"}, NativeOperations: map[string][]string{"agent": {"catalog.lookup"}}}
	spec := workflow.Spec{Mode: "application-api", Transport: "native", ReadOnly: true, Operations: env.NativeOperations, NativePolicySHA256: appleEventPolicyHash(env)}
	if e := validateAppleEventPolicy(env); e != nil {
		t.Fatal(e)
	}
	if _, e := authorizedWorkflowRules(a, env, "agent", spec); e != nil {
		t.Fatal(e)
	}
	a.NativeOperations = nil
	if _, e := authorizedWorkflowRules(a, env, "agent", spec); e == nil {
		t.Fatal("missing native grant admitted")
	}
	for _, mutate := range []func(*Environment){func(e *Environment) { e.Kind = "browser" }, func(e *Environment) { e.MacWorkflowPolicy = macWorkflowEnv().MacWorkflowPolicy }, func(e *Environment) { e.AppleEventPolicy.Method.EventID = "****" }, func(e *Environment) { e.AppleEventPolicy.Method.MaxReplyBytes = 65537 }, func(e *Environment) { e.NativeOperations = []string{"other"} }} {
		bad := appleEnv()
		mutate(&bad)
		if validateAppleEventPolicy(bad) == nil {
			t.Fatal("invalid policy admitted")
		}
	}
	changed := appleEnv()
	changed.AppleEventPolicy.Method.EventID = "dele"
	if authorizeAppleEvent(a, changed, "owner", spec) == nil {
		t.Fatal("changed policy reused version")
	}
	spec.Mode = "interactive"
	spec.Transport = "cua"
	if _, e := authorizedWorkflowRules(a, env, "owner", spec); e == nil {
		t.Fatal("API policy admitted UI workflow")
	}
	if allowedOperation(a, "agent", "macos.api.call") {
		t.Fatal("discovery operation default granted")
	}
}
func TestAppleEventWorkerCheckpointPersistsFence(t *testing.T) {
	root := t.TempDir()
	s, e := New(root, "missing-go", "missing-cua")
	if e != nil {
		t.Fatal(e)
	}
	s.state.Environments["env"] = appleEnv()
	s.state.Captures["run"] = CaptureRecord{RunID: "run", AccountID: "a", EnvironmentID: "env", State: "running", Started: time.Now()}
	w := AppleWorker{PID: 42, Identity: "42:1:1", CallID: "call"}
	if e = s.recordAppleWorker("run", w); e != nil {
		t.Fatal(e)
	}
	if !s.state.Captures["run"].cleanupUnresolved() {
		t.Fatal("pending worker did not fence cleanup")
	}
	other := w
	other.CallID = "other"
	if s.recordAppleWorker("run", other) == nil {
		t.Fatal("live worker replaced")
	}
	other.Closed = true
	if s.recordAppleWorker("run", other) == nil {
		t.Fatal("foreign closure accepted")
	}
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	s, e = New(root, "missing-go", "missing-cua")
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	if !s.state.Captures["run"].cleanupUnresolved() || s.state.Captures["run"].AppleWorker.CallID != "call" {
		t.Fatal("restart lost worker fence")
	}
}
func TestAppleEventLiveWorkerCannotBeVerifiedGone(t *testing.T) {
	if !appleevents.Available() {
		t.Skip("macOS identity required")
	}
	id, live, e := appleevents.WorkerIdentity(os.Getpid())
	if e != nil || !live {
		t.Fatal(id, live, e)
	}
	if verifyAppleWorkerClosed(&AppleWorker{PID: os.Getpid(), Identity: id}) == nil {
		t.Fatal("live worker accepted as gone")
	}
}
func TestAppleEventDiscoveryRequiresProtectedMatchingUIAndReply(t *testing.T) {
	s, e := New(t.TempDir(), "missing-go", "missing-cua")
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	env := appleEnv()
	a := Account{ID: "a"}
	began := time.Now().Add(-time.Second)
	binding := cua.NativeBinding{BundleID: env.MacOS.BundleID, WindowTitle: "Catalog", PID: 42, WindowID: 7, ProcessIdentity: "42:1:1"}
	appendEvent := func(ev evidence.Event, raw []byte) evidence.Event {
		ev.AccountID = "a"
		ev.RunID = "run"
		ev.EnvironmentID = "env"
		ev.ProcessID = 42
		ev.TargetID = "7"
		ev.TargetType = "macos-window"
		ev.SessionID = "session"
		out, e := s.Evidence.Append(ev, raw)
		if e != nil {
			t.Fatal(e)
		}
		return out
	}
	appendEvent(evidence.Event{Kind: "capture.start", Data: map[string]any{"binding": binding}}, nil)
	tree := macTree()
	tree.Nodes[0].Value = `{"query":"blue","items":[]}`
	raw, _ := json.Marshal(tree)
	links := []evidence.Link{{ActionID: "action"}}
	ui := appendEvent(evidence.Event{Kind: "desktop.ui", Links: links}, raw)
	end := appendEvent(evidence.Event{Kind: "action.end", Links: links, Data: map[string]any{"tool": "desktop_snapshot", "succeeded": true, "snapshot_id": tree.ID, "artifacts": []string{"run/" + ui.ID}}}, nil)
	s.state.Captures["run"] = CaptureRecord{RunID: "run", AccountID: "a", EnvironmentID: "env", State: "completed", ProcessID: 42, Started: began, Ended: time.Now()}
	spec := workflow.Spec{Evidence: []string{"run/" + end.ID}}
	if s.appleEventDiscovery(a, env, spec) == nil {
		t.Fatal("UI-only API discovery accepted")
	}
	receipt := appleevents.Receipt{Target: appleevents.Target{PID: 42, ProcessIdentity: binding.ProcessIdentity, BundleID: binding.BundleID}, EventClass: "WFLW", EventID: "look", WorkerPID: 43, PermissionChecked: true, WorkerClosed: true, ReplyVerified: true, Dispatched: true, Result: json.RawMessage(`{"query":"blue","items":[]}`)}
	raw, _ = json.Marshal(appleEventAudit{Arguments: json.RawMessage(`{"query":"blue"}`), Receipt: receipt})
	api := appendEvent(evidence.Event{Kind: "macos.appleevent.operation", Data: map[string]any{"policy_sha256": appleEventPolicyHash(env), "succeeded": true}}, raw)
	r := s.state.Captures["run"]
	r.Ended = time.Now()
	s.state.Captures["run"] = r
	spec.Evidence = append(spec.Evidence, "run/"+api.ID)
	if e = s.appleEventDiscovery(a, env, spec); e != nil {
		t.Fatal(e)
	}
	env.AppleEventPolicy.Method.EventID = "dele"
	if s.appleEventDiscovery(a, env, spec) == nil {
		t.Fatal("foreign policy discovery accepted")
	}
	env = appleEnv()
	r.AppleWorker = &AppleWorker{PID: 42, Identity: "42:1:1"}
	s.state.Captures["run"] = r
	if s.appleEventDiscovery(a, env, spec) == nil {
		t.Fatal("unresolved worker discovery accepted")
	}
	refs := []string{}
	var last json.RawMessage
	op := s.appleEventOperation(a, env, "missing", "", &refs, &last)
	if _, e = op.Handle(context.Background(), []byte(`{"query":null}`)); e == nil {
		t.Fatal("null argument admitted")
	}
}
