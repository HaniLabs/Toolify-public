package service

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/spaces"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

func dbusTestEnv() Environment {
	p := &DBusPolicy{Operation: "catalog.lookup", Argument: "query", Method: spaces.DBusMethod{BusName: "org.example.Catalog", ObjectPath: "/Catalog", Interface: "org.example.Catalog", Member: "Lookup", ReadOnlyAssurance: "Owner verifies this only reads the catalog.", MaxInputBytes: 200, MaxOutputBytes: 65536, MaxCalls: 1}}
	p.Outcome.Name = "Result"
	p.Outcome.Role = "text_field"
	return Environment{ID: "env", Kind: "linux-space", Space: &spaces.Target{Name: "local:test", WindowTitle: "Catalog"}, LinuxDBus: true, DBusPolicy: p, NativeOperations: []string{p.Operation}}
}
func TestDBusPolicyAuthorityAndNumericComparison(t *testing.T) {
	env := dbusTestEnv()
	if err := validateEnvironment(env); err != nil {
		t.Fatal(err)
	}
	a := Account{ID: "a", EnvironmentID: env.ID, Principals: []string{"agent"}, NativeOperations: map[string][]string{"agent": {"catalog.lookup"}}}
	spec := workflow.Spec{Mode: "application-api", Transport: "native", ReadOnly: true, Operations: []string{"catalog.lookup"}, NativePolicySHA256: dbusPolicyHash(env)}
	if err := authorizeNative(a, env, "agent", spec); err != nil {
		t.Fatal(err)
	}
	a.NativeOperations = nil
	if authorizeNative(a, env, "agent", spec) == nil {
		t.Fatal("ungranted call")
	}
	if err := authorizeNative(a, env, "owner", spec); err != nil {
		t.Fatal(err)
	}
	spec.NativePolicySHA256 = "wrong"
	if authorizeNative(a, env, "owner", spec) == nil {
		t.Fatal("policy swap")
	}
	env.LinuxDBus = false
	if validateEnvironment(env) == nil {
		t.Fatal("policy without evidence collection")
	}
	env = dbusTestEnv()
	env.NativeOperations = []string{"other"}
	if validateEnvironment(env) == nil {
		t.Fatal("operation mismatch")
	}
	if sameDBusJSON([]byte(`{"n":9007199254740992}`), []byte(`{"n":9007199254740993}`)) {
		t.Fatal("large distinct integers rounded into equality")
	}
	if !sameDBusJSON([]byte(`{"a":1,"b":2}`), []byte(` { "b":2, "a":1 } `)) {
		t.Fatal("JSON property order affects comparison")
	}
}
func TestStoredDBusOutcomeRequiresFreshCompletedBoundProtectedUI(t *testing.T) {
	s, err := New(t.TempDir(), "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	env := dbusTestEnv()
	a := Account{ID: "a", EnvironmentID: env.ID}
	now := time.Now().UTC()
	created := now.Add(-2 * time.Second)
	binding := spaces.Binding{Space: env.Space.Name, WindowTitle: env.Space.WindowTitle, WindowID: "window", ProcessID: 42, BootID: "boot", ProcessStart: "123"}
	s.state.Captures["run"] = CaptureRecord{RunID: "run", AccountID: "a", EnvironmentID: env.ID, ProcessID: 42, State: "completed", Started: now.Add(-time.Second), Ended: now.Add(time.Second)}
	s.Evidence.Append(evidence.Event{RunID: "run", AccountID: "a", EnvironmentID: env.ID, Kind: "capture.start", Data: map[string]any{"binding": binding}}, nil)
	raw, _ := json.Marshal(spaces.Snapshot{ID: "snapshot", Nodes: []spaces.Node{{ID: "result", Name: "Result", Role: "text_field", Value: `{"query":"blue","total":19}`, Bounds: []float64{0, 0, 100, 20}}}})
	ev, err := s.Evidence.Append(evidence.Event{RunID: "run", AccountID: "a", EnvironmentID: env.ID, Kind: "desktop.ui", ProcessID: 42, SessionID: "boot", TargetID: "window", Links: []evidence.Link{{ActionID: "action", Status: "observed"}}}, raw)
	if err != nil {
		t.Fatal(err)
	}
	end, err := s.Evidence.Append(evidence.Event{RunID: "run", AccountID: "a", EnvironmentID: env.ID, Kind: "action.end", ProcessID: 42, SessionID: "boot", TargetID: "window", Links: []evidence.Link{{ActionID: "action", Status: "observed"}}, Data: map[string]any{"tool": "desktop_snapshot", "succeeded": true, "snapshot_id": "snapshot", "artifacts": []string{"run/" + ev.ID}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ref := "run/" + end.ID
	got, _, err := s.storedDBusOutcome(a, env, ref, created)
	if err != nil || !strings.Contains(string(got), "19") {
		t.Fatal(string(got), err)
	}
	for _, state := range []string{"running", "failed", "interrupted"} {
		r := s.state.Captures["run"]
		r.State = state
		s.state.Captures["run"] = r
		if _, _, err = s.storedDBusOutcome(a, env, ref, created); err == nil {
			t.Fatal("noncompleted outcome", state)
		}
	}
	r := s.state.Captures["run"]
	r.State = "completed"
	r.CleanupError = "uncertain"
	s.state.Captures["run"] = r
	if _, _, err = s.storedDBusOutcome(a, env, ref, created); err == nil {
		t.Fatal("uncertain cleanup")
	}
	r.CleanupError = ""
	s.state.Captures["run"] = r
	if _, _, err = s.storedDBusOutcome(a, env, ref, time.Now()); err == nil {
		t.Fatal("pre-version outcome")
	}
	a.ID = "foreign"
	if _, _, err = s.storedDBusOutcome(a, env, ref, created); err == nil {
		t.Fatal("cross account outcome")
	}
}
func TestDBusDiscoveryAdmissionRequiresProtectedMatchingMethod(t *testing.T) {
	s, err := New(t.TempDir(), "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	env := dbusTestEnv()
	a := Account{ID: "a", EnvironmentID: env.ID}
	s.state.Captures["run"] = CaptureRecord{RunID: "run", AccountID: "a", EnvironmentID: env.ID, State: "completed"}
	raw := []byte(`{"type":"method_call","destination":"org.example.Catalog","path":"/Catalog","interface":"org.example.Catalog","member":"Lookup","payload":{"type":"s","data":["blue"]}}`)
	ev, err := s.Evidence.Append(evidence.Event{RunID: "run", AccountID: "a", EnvironmentID: env.ID, Kind: "linux.dbus.message"}, raw)
	if err != nil {
		t.Fatal(err)
	}
	spec := workflow.Spec{Evidence: []string{"run/" + ev.ID}}
	if err = s.dbusDiscovery(a, env, spec); err != nil {
		t.Fatal(err)
	}
	env.DBusPolicy.Method.Member = "Delete"
	if s.dbusDiscovery(a, env, spec) == nil {
		t.Fatal("different method admitted")
	}
	if _, err = s.Call(context.Background(), "owner", "environment.put", map[string]any{"id": "bad", "kind": "browser", "origins": []string{"https://example.com"}, "dbus_policy": env.DBusPolicy}); err == nil {
		t.Fatal("policy on browser")
	}
}

func TestDBusArgumentRejectsNullAndUndeclaredFields(t *testing.T) {
	for _, raw := range []string{`null`, `{}`, `{"query":null}`, `{"query":1}`, `{"query":[]}`, `{"other":"blue"}`, `{"query":"blue","other":1}`} {
		if _, err := parseDBusArgument("query", json.RawMessage(raw)); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
	for _, value := range []string{"", "blue", "café"} {
		raw, _ := json.Marshal(map[string]string{"query": value})
		got, err := parseDBusArgument("query", raw)
		if err != nil || got != value {
			t.Fatal(got, err)
		}
	}
}
