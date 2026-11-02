package service

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/android"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/collector"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

func TestRemoteAndroidWorkflowProtectedDiscoveryBinding(t *testing.T) {
	for _, variant := range []string{"valid", "missing", "foreign-session", "foreign-host", "foreign-environment", "malformed"} {
		t.Run(variant, func(t *testing.T) {
			s, err := New(t.TempDir(), "missing-go", "missing-cua")
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			env := androidWorkflowEnv()
			env.Kind = "android-remote"
			env.AndroidUSBSerial = ""
			env.AndroidRemote = remoteEnvironment().AndroidRemote
			owned := android.RemoteOwnership{HostID: env.AndroidRemote.HostID, HostKeySHA256: env.AndroidRemote.HostKeySHA256, DeviceID: env.AndroidRemote.DeviceID, SessionID: "0123456789abcdef0123456789abcdef"}
			s.state.AndroidRemoteOwnership = map[string]android.RemoteOwnership{"run": owned}
			binding := androidWorkflowBinding{Serial: "fixture", Boot: owned.HostID, Package: env.AndroidPackage}
			owner := map[string]any{"host_id": owned.HostID, "device_id": owned.DeviceID, "session_id": owned.SessionID, "package": env.AndroidPackage}
			full := map[string]any{"remote_owner": owner, "runtime": "remote-usb", "cua_version": "0.9.1", "device_lease_held": true, "device_and_server_owned": false, "package": binding.Package, "serial": binding.Serial, "boot_id": binding.Boot}
			if variant == "foreign-session" {
				owner["session_id"] = "fedcba9876543210fedcba9876543210"
			}
			if variant == "foreign-host" {
				owner["host_id"] = "foreign"
			}
			raw, err := json.Marshal(full)
			if err != nil {
				t.Fatal(err)
			}
			if variant == "missing" {
				raw = nil
			}
			if variant == "malformed" {
				raw = []byte(`{"broken"`)
			}
			startEnv := env.ID
			if variant == "foreign-environment" {
				startEnv = "foreign"
			}
			started := time.Now().UTC()
			start, err := s.Evidence.Append(evidence.Event{AccountID: "a", RunID: "run", EnvironmentID: startEnv, Kind: "capture.start", Data: map[string]any{"binding": full}}, raw)
			if err != nil {
				t.Fatal(err)
			}
			public, _ := json.Marshal(start.Data)
			if strings.Contains(string(public), owned.SessionID) {
				t.Fatal("private remote session exposed in public journal")
			}
			links := []evidence.Link{{ActionID: "action"}}
			ui, err := s.Evidence.Append(evidence.Event{AccountID: "a", RunID: "run", EnvironmentID: env.ID, TargetType: env.Kind, TargetID: binding.Serial, SessionID: binding.Boot, Kind: "android.ui", Links: links}, androidWorkflowXML())
			if err != nil {
				t.Fatal(err)
			}
			end, err := s.Evidence.Append(evidence.Event{AccountID: "a", RunID: "run", EnvironmentID: env.ID, TargetType: env.Kind, TargetID: binding.Serial, SessionID: binding.Boot, Kind: "action.end", Links: links, Data: map[string]any{"tool": "android_snapshot", "succeeded": true, "artifacts": []string{"run/" + ui.ID}, "result": map[string]any{"snapshot_id": "snapshot", "interaction_available": true, "size": map[string]int{"width": 1080, "height": 1920}, "scope": binding}}}, nil)
			if err != nil {
				t.Fatal(err)
			}
			s.state.Captures["run"] = CaptureRecord{RunID: "run", AccountID: "a", EnvironmentID: env.ID, State: "completed", Started: started, Ended: time.Now().UTC()}
			result, _, err := s.storedAndroidWorkflowOutcome(Account{ID: "a"}, env, "run/"+end.ID, time.Time{})
			if variant == "valid" {
				if err != nil || !sameDBusJSON(result, json.RawMessage(`{"query":"tea","total":8}`)) {
					t.Fatal(string(result), err)
				}
			} else if err == nil {
				t.Fatal("invalid protected remote discovery admitted")
			}
		})
	}
}

func androidWorkflowEnv() Environment {
	return Environment{ID: "env", Kind: "android-usb", AndroidPackage: "org.example.Catalog", AndroidUSBSerial: "fixture", AndroidSharedDevice: true, AndroidWorkflowPolicy: &AndroidWorkflowPolicy{Operation: "android.catalog.lookup", Argument: "query", Reset: AndroidSelector{Class: "android.widget.Button", Description: "Reset"}, Input: AndroidSelector{Class: "android.widget.EditText", Description: "Query"}, Submit: AndroidSelector{Class: "android.widget.Button", Description: "Submit"}, Outcome: AndroidSelector{Class: "android.widget.TextView", Description: "Result"}, OutcomeArgument: "query", MaxInputBytes: 200, MaxCalls: 1, ReadOnlyAssurance: "The reset only clears the query; submit reads a controlled catalog without external writes."}}
}
func androidWorkflowXML() []byte {
	return []byte(`<hierarchy><node package="org.example.Catalog" class="android.widget.Button" content-desc="Reset" text="Reset" password="false" enabled="true" clickable="true" bounds="[10,10][100,30]" workflow-ref="n1"/><node package="org.example.Catalog" class="android.widget.EditText" content-desc="Query" text="tea" focused="true" password="false" enabled="true" clickable="true" bounds="[10,40][100,60]" workflow-ref="n2"/><node package="org.example.Catalog" class="android.widget.Button" content-desc="Submit" text="Submit" password="false" enabled="true" clickable="true" bounds="[10,70][100,90]" workflow-ref="n3"/><node package="org.example.Catalog" class="android.widget.TextView" content-desc="Result" text="{&quot;query&quot;:&quot;tea&quot;,&quot;total&quot;:8}" password="false" enabled="true" bounds="[10,100][100,200]" workflow-ref="n4"/></hierarchy>`)
}
func androidTestView(t *testing.T) androidWorkflowView {
	t.Helper()
	v, e := parseAndroidWorkflowView(androidWorkflowXML(), androidWorkflowView{ID: "snapshot", Serial: "fixture", Boot: "boot", Package: "org.example.Catalog", Width: 1080, Height: 1920})
	if e != nil {
		t.Fatal(e)
	}
	return v
}
func TestAndroidWorkflowPolicyAndAuthority(t *testing.T) {
	env := androidWorkflowEnv()
	if e := validateEnvironment(env); e != nil {
		t.Fatal(e)
	}
	a := Account{Principals: []string{"agent"}, InteractiveOperations: map[string][]string{"agent": {env.AndroidWorkflowPolicy.Operation}}}
	spec := workflow.Spec{Mode: "interactive", Transport: "cua", ReadOnly: true, Operations: []string{env.AndroidWorkflowPolicy.Operation}, InteractivePolicySHA256: interactivePolicyHash(env)}
	if _, e := authorizedWorkflowRules(a, env, "agent", spec); e != nil {
		t.Fatal(e)
	}
	for _, modify := range []func(*Environment){func(e *Environment) { e.Kind = "browser" }, func(e *Environment) { e.AndroidWorkflowPolicy.MaxCalls = 5 }, func(e *Environment) { e.AndroidWorkflowPolicy.ReadOnlyAssurance = "" }, func(e *Environment) { e.AndroidWorkflowPolicy.Input.Text = "dynamic" }, func(e *Environment) { e.AndroidWorkflowPolicy.Reset = e.AndroidWorkflowPolicy.Submit }, func(e *Environment) { e.NativeOperations = []string{batteryOperation} }} {
		bad := androidWorkflowEnv()
		modify(&bad)
		if validateAndroidWorkflowPolicy(bad) == nil {
			t.Fatal("invalid policy admitted")
		}
	}
	changed := androidWorkflowEnv()
	changed.AndroidUSBSerial = "other"
	if authorizeInteractive(a, changed, "agent", spec) == nil {
		t.Fatal("device policy hash changed without refusal")
	}
	if authorizeInteractive(a, env, "other", spec) == nil {
		t.Fatal("operation grant bypassed")
	}
	spec.RequiresAuth = true
	if authorizeInteractive(a, env, "owner", spec) == nil {
		t.Fatal("unimplemented auth accepted")
	}
	spec.RequiresAuth = false
	spec.Mode = "application-api"
	spec.Transport = "native"
	if _, e := authorizedWorkflowRules(a, env, "owner", spec); e == nil {
		t.Fatal("UI operation misclassified as app API")
	}
}
func TestAndroidWorkflowProjectionAndSelectors(t *testing.T) {
	p := *androidWorkflowEnv().AndroidWorkflowPolicy
	v := androidTestView(t)
	if e := androidWorkflowControls(p, v); e != nil {
		t.Fatal(e)
	}
	result, e := projectAndroidWorkflowJSON(p, v)
	if e != nil || !androidWorkflowEcho(p, result, "tea") || androidWorkflowEcho(p, result, "mug") {
		t.Fatal(string(result), e)
	}
	if androidWorkflowPendingResult(p, v, "tea") == nil {
		t.Fatal("stale matching result could falsely prove a later submission")
	}
	if e = androidWorkflowPendingResult(p, v, "mug"); e != nil {
		t.Fatal("different query can establish a changed result", e)
	}
	v.Nodes[3]["text"] = "Ready"
	if e = androidWorkflowPendingResult(p, v, "tea"); e != nil {
		t.Fatal("cleared result should permit a fresh query", e)
	}
	// Different selector syntax must not alias the same physical button.
	p.Reset = AndroidSelector{Class: "android.widget.Button", Text: "Submit"}
	if androidWorkflowControls(p, v) == nil {
		t.Fatal("aliased controls accepted")
	}
	p = *androidWorkflowEnv().AndroidWorkflowPolicy
	for _, change := range []func(androidWorkflowView){func(v androidWorkflowView) { v.Nodes[3]["password"] = "true" }, func(v androidWorkflowView) { v.Nodes[3]["bounds"] = "[0,0][9999,9999]" }, func(v androidWorkflowView) { v.Nodes[3]["text"] = `{"query":null}` }, func(v androidWorkflowView) { v.Nodes[3]["text"] = strings.Repeat("x", 65537) }} {
		view := androidTestView(t)
		change(view)
		if _, e := projectAndroidWorkflowJSON(p, view); e == nil {
			t.Fatal("invalid result accepted")
		}
	}
	v = androidTestView(t)
	v.Nodes = append(v.Nodes, v.Nodes[3])
	if _, e := projectAndroidWorkflowJSON(p, v); e == nil {
		t.Fatal("duplicate selector accepted")
	}
	for _, raw := range []string{`<wrong/>`, `<hierarchy><node x="1" x="2"/></hierarchy>`, strings.Repeat("<hierarchy>", 129)} {
		if _, e := parseAndroidWorkflowView([]byte(raw), v); e == nil {
			t.Fatal("invalid XML accepted")
		}
	}
}
func TestAndroidWorkflowArgumentsBeforeRuntime(t *testing.T) {
	env := androidWorkflowEnv()
	s, e := New(t.TempDir(), "missing-go", "missing-cua")
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	refs := []string{}
	var last json.RawMessage
	op := s.androidWorkflowOperation(Account{ID: "a"}, env, "missing", "owner", &refs, &last)
	for _, input := range []string{`{}`, `{"query":null}`, `{"query":"é"}`, `{"query":"text","shell":"extra"}`, `{"query":"line\n"}`} {
		if _, e := op.Handle(context.Background(), json.RawMessage(input)); e == nil {
			t.Fatal("invalid input reached runtime")
		}
	}
	if len(refs) != 0 {
		t.Fatal("invalid input produced observations")
	}
	if got, e := androidWorkflowArgument(*env.AndroidWorkflowPolicy, json.RawMessage(`{"query":""}`)); e != nil || got != "" {
		t.Fatal("empty query after declared reset should be supported", e)
	}
}
func TestAndroidWorkflowProtectedEvidenceAndReservation(t *testing.T) {
	s, e := New(t.TempDir(), "missing-go", "missing-cua")
	if e != nil {
		t.Fatal(e)
	}
	defer func() { s.captures = map[string]*Capture{}; s.Close() }()
	env := androidWorkflowEnv()
	binding := androidWorkflowBinding{Serial: "fixture", Boot: "boot", Package: env.AndroidPackage}
	links := []evidence.Link{{ActionID: "action"}}
	ui, e := s.Evidence.Append(evidence.Event{AccountID: "a", RunID: "run", EnvironmentID: env.ID, TargetType: env.Kind, TargetID: binding.Serial, SessionID: binding.Boot, Kind: "android.ui", Links: links}, androidWorkflowXML())
	if e != nil {
		t.Fatal(e)
	}
	end, e := s.Evidence.Append(evidence.Event{AccountID: "a", RunID: "run", EnvironmentID: env.ID, TargetType: env.Kind, TargetID: binding.Serial, SessionID: binding.Boot, Kind: "action.end", Links: links, Data: map[string]any{"tool": "android_snapshot", "succeeded": true, "artifacts": []string{"run/" + ui.ID}, "result": map[string]any{"snapshot_id": "snapshot", "interaction_available": true, "size": map[string]int{"width": 1080, "height": 1920}, "scope": binding}}}, nil)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.androidWorkflowTree("a", "run", env, binding, end, time.Minute); e != nil {
		t.Fatal(e)
	}
	for _, change := range []func(*evidence.Event){func(e *evidence.Event) { e.TargetID = "other" }, func(e *evidence.Event) { e.SessionID = "other" }, func(e *evidence.Event) { e.Received = time.Now().Add(-2 * time.Minute) }, func(e *evidence.Event) { e.Links = []evidence.Link{{ActionID: "other"}} }} {
		bad := end
		change(&bad)
		if _, e = s.androidWorkflowTree("a", "run", env, binding, bad, time.Minute); e == nil {
			t.Fatal("forged/stale evidence accepted")
		}
	}
	if _, e = s.androidWorkflowTree("other", "run", env, binding, end, time.Minute); e == nil {
		t.Fatal("foreign account evidence accepted")
	}
	c := &Capture{ctx: context.Background(), Scope: collector.Scope{RunID: "run", AccountID: "a", EnvironmentID: env.ID}, WorkflowOwner: "job"}
	s.captures["run"] = c
	if _, e = s.androidAction(context.Background(), "a", env, map[string]any{"run_id": "run", "tool": "android_snapshot", "arguments": map[string]any{}}); e == nil || !strings.Contains(e.Error(), "reserved") {
		t.Fatal("reserved capture exposed", e)
	}
}
