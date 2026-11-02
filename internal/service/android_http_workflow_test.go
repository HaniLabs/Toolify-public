package service

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/android"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/broker"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

func androidHTTPEnv() Environment {
	e := androidWorkflowEnv()
	e.Kind = "android-emulator"
	e.AndroidUSBSerial = ""
	e.AndroidSharedDevice = false
	e.AndroidHTTPProxy = &android.HTTPProxy{Kind: "http", Address: "10.0.2.2:17345"}
	e.AndroidHTTPCapture = &AndroidHTTPCapture{Origins: []string{"http://10.0.2.2:7345"}, EmulatorHostAlias: true, DisruptiveProxyAssurance: true}
	e.Origins = []string{"http://127.0.0.1:7345"}
	e.HTTPRules = []broker.Rule{{ID: "catalog.lookup", URL: e.Origins[0] + "/api/search", Method: "GET", ReadOnly: true, Network: "loopback", Query: map[string]broker.Parameter{"q": {Required: true, MaxBytes: 100}}, MaxCalls: 1, MaxResponseBytes: 4096}}
	return e
}
func androidHTTPSpec(e Environment) workflow.Spec {
	return workflow.Spec{Mode: "http", Transport: "broker", ReadOnly: true, Operations: []string{"catalog.lookup"}, AllowedOrigins: e.Origins, HTTPOutcomePolicySHA256: androidHTTPPolicyHash(e)}
}
func TestAndroidHTTPAuthority(t *testing.T) {
	e := androidHTTPEnv()
	if err := validateEnvironment(e); err != nil {
		t.Fatal(err)
	}
	a := Account{Principals: []string{"agent"}, HTTPOperations: map[string][]string{"agent": {"catalog.lookup"}}}
	spec := androidHTTPSpec(e)
	if _, err := authorizedWorkflowRules(a, e, "agent", spec); err != nil {
		t.Fatal(err)
	}
	if _, err := authorizedWorkflowRules(a, e, "other", spec); err == nil {
		t.Fatal("HTTP grant bypass")
	}
	for _, change := range []func(*Environment){func(v *Environment) { v.Kind = "android-usb" }, func(v *Environment) { v.AndroidWorkflowPolicy = nil }, func(v *Environment) { v.AndroidHTTPCapture = nil }, func(v *Environment) { v.Origins = []string{"http://127.0.0.1:9999"} }, func(v *Environment) { v.HTTPRules[0].Auth = true }, func(v *Environment) { v.HTTPRules[0].Method = "POST" }} {
		v := androidHTTPEnv()
		change(&v)
		if validateAndroidHTTPRules(v) == nil {
			t.Fatal("unsupported HTTP environment admitted")
		}
	}
	changed := androidHTTPEnv()
	changed.HTTPRules[0].Query["q"] = broker.Parameter{MaxBytes: 10}
	if _, err := authorizedWorkflowRules(a, changed, "owner", spec); err == nil {
		t.Fatal("changed policy admitted")
	}
	spec.Transport = "direct"
	if _, err := authorizedWorkflowRules(a, e, "owner", spec); err == nil {
		t.Fatal("direct unbrokered execution admitted")
	}
}
func TestAndroidHTTPProtectedDiscovery(t *testing.T) {
	s, err := New(t.TempDir(), "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	env := androidHTTPEnv()
	a := Account{ID: "a"}
	binding := androidWorkflowBinding{Serial: "fixture", Boot: "boot", Package: env.AndroidPackage, Proxy: env.AndroidHTTPProxy.Binding()}
	started := time.Now().UTC()
	appendEvent := func(v evidence.Event, raw []byte) evidence.Event {
		t.Helper()
		v.AccountID = a.ID
		v.EnvironmentID = env.ID
		v.RunID = "run"
		out, e := s.Evidence.Append(v, raw)
		if e != nil {
			t.Fatal(e)
		}
		return out
	}
	appendEvent(evidence.Event{Kind: "capture.start", Data: map[string]any{"binding": binding}}, nil)
	flow := func(body, url string) evidence.Event {
		id := "flow" + evidence.ID()
		raw, _ := json.Marshal(map[string]any{"flow_id": id, "started": float64(time.Now().UnixNano()) / 1e9, "finished": float64(time.Now().UnixNano()) / 1e9, "url": url, "origin": "http://10.0.2.2:7345", "method": "GET", "status": 200, "request": map[string]any{"body_base64": []byte{}}, "response": map[string]any{"body_base64": []byte(body)}})
		return appendEvent(evidence.Event{Kind: "network.http.flow", RequestID: id, TargetType: "http-proxy", TargetID: "127.0.0.1:17345", Clock: evidence.Clock{Source: "mitmproxy-host-wall", Unit: "unix-seconds"}}, raw)
	}
	middle := flow(`{"selection_id":"chain-public-value"}`, "http://10.0.2.2:7345/select?q=tea")
	time.Sleep(time.Millisecond)
	good := flow(`{"query":"tea","total":8}`, "http://10.0.2.2:7345/api/search?q=tea&selection_id=chain-public-value")
	wrong := flow(`{"query":"tea","total":999}`, "http://10.0.2.2:7345/api/search?q=tea")
	path := flow(`{"query":"tea","total":8}`, "http://10.0.2.2:7345/other?q=tea")
	links := []evidence.Link{{ActionID: "action"}}
	base := evidence.Event{TargetType: env.Kind, TargetID: binding.Serial, SessionID: binding.Boot, Links: links, Kind: "android.ui"}
	ui := appendEvent(base, androidWorkflowXML())
	base.Kind = "action.end"
	base.Data = map[string]any{"tool": "android_snapshot", "succeeded": true, "artifacts": []string{"run/" + ui.ID}, "result": map[string]any{"snapshot_id": "snapshot", "interaction_available": true, "size": map[string]int{"width": 1080, "height": 1920}, "scope": binding}}
	end := appendEvent(base, nil)
	s.state.Captures["run"] = CaptureRecord{RunID: "run", AccountID: a.ID, EnvironmentID: env.ID, State: "completed", Started: started, Ended: time.Now().UTC()}
	spec := androidHTTPSpec(env)
	spec.Evidence = []string{"run/" + end.ID, "run/" + good.ID}
	if e := s.androidHTTPDiscovery(a, env, spec); e != nil {
		t.Fatal(e)
	}

	chainEnv := env
	chainEnv.HTTPRules = append(append([]broker.Rule{}, env.HTTPRules...), broker.Rule{ID: "catalog.select", URL: "http://127.0.0.1:7345/select", Method: "GET", ReadOnly: true})
	chainSpec := spec
	chainSpec.Operations = []string{"catalog.select", "catalog.lookup"}
	chainSpec.Evidence = append(append([]string{}, spec.Evidence...), "run/"+middle.ID)
	if e := s.androidHTTPDiscovery(a, chainEnv, chainSpec); e != nil {
		t.Fatal("connected intermediate response refused", e)
	}
	unconnected := flow(`{"selection_id":"different-public-value"}`, "http://10.0.2.2:7345/select?q=tea")
	chainSpec.Evidence = []string{"run/" + end.ID, "run/" + good.ID, "run/" + unconnected.ID}
	if s.androidHTTPDiscovery(a, chainEnv, chainSpec) == nil {
		t.Fatal("unconnected intermediate admitted")
	}
	for _, ref := range []string{"run/" + wrong.ID, "run/" + path.ID, "other/" + good.ID} {
		bad := spec
		bad.Evidence = []string{"run/" + end.ID, ref}
		if s.androidHTTPDiscovery(a, env, bad) == nil {
			t.Fatal("unmatched response admitted", ref)
		}
	}
	late := flow(`{"query":"tea","total":8}`, "http://10.0.2.2:7345/api/search?q=tea")
	bad := spec
	bad.Evidence = []string{"run/" + end.ID, "run/" + late.ID}
	if s.androidHTTPDiscovery(a, env, bad) == nil {
		t.Fatal("response after outcome admitted")
	}
	v := workflow.Version{Spec: spec, Created: started.Add(-time.Second)}
	v.Spec.Evidence = []string{"discovery/previous"}
	cases := []workflow.Validation{{Input: json.RawMessage(`{"query":"coffee"}`), Expected: json.RawMessage(`{"query":"tea","total":8}`), OutcomeEvidence: "run/" + end.ID}, {Input: json.RawMessage(`{"query":"mug"}`), Expected: json.RawMessage(`{}`), OutcomeEvidence: "another/absent"}}
	_, e := s.validateAndroidHTTP(context.Background(), a, env, "owner", v, map[string]any{"cases": cases})
	if e == nil || !strings.Contains(e.Error(), "result/input") {
		t.Fatal("wrong input echo passed protected validation", e)
	}
}
