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

func compositeDOMFixture() (Environment, compositeDOMContract, json.RawMessage, json.RawMessage, json.RawMessage) {
	input := json.RawMessage(`{"sku":"12345","zip":"01234"}`)
	contract := compositeDOMContract{
		Query:      interactive.CompositeQueryTemplate{Endpoint: "https://example.test/api", QueryKey: "variables", Object: json.RawMessage(`{"sku":"","destination":""}`), Fields: map[string]interactive.CompositeField{"sku": {MinDigits: 5, MaxDigits: 5}, "zip": {MinDigits: 5, MaxDigits: 5, AllowLeadingZero: true}}, Slots: []interactive.CompositeSlot{{Path: []string{"sku"}, Field: "sku"}, {Path: []string{"destination"}, Field: "zip"}}},
		Projection: interactive.JSONOutcome{Fields: map[string]interactive.JSONField{"sku": {Path: []string{"sku"}}, "zip": {Path: []string{"zip"}}, "condition": {Path: []string{"condition"}}, "available": {Path: []string{"available"}}, "items": {Path: []string{"items"}}}},
	}
	constant := "NEW"
	one := 1
	contract.Assertions = []compositeDOMAssertion{{Field: "sku", InputField: "sku"}, {Field: "zip", InputField: "zip"}, {Field: "condition", Constant: &constant}, {Field: "items", ArrayLength: &one}}
	env := Environment{ID: "env", Kind: "browser", Origins: []string{"https://example.test"}}
	bound, _ := interactive.BindCompositeQuery(contract.Query, input, env.Origins)
	source := `{"sku":"12345","zip":"01234","condition":"NEW","available":false,"items":["x"]}`
	raw, _ := json.Marshal(map[string]any{
		"strings": []string{bound.URL, "#document", "HTML", "BODY", "PRE", "#text", "block", "visible", source},
		"documents": []any{map[string]any{"documentURL": 0, "baseURL": 0,
			"nodes":  map[string]any{"parentIndex": []int{-1, 0, 1, 2, 3}, "nodeType": []int{9, 1, 1, 1, 3}, "nodeName": []int{1, 2, 3, 4, 5}, "nodeValue": []int{-1, -1, -1, -1, 8}},
			"layout": map[string]any{"nodeIndex": []int{0, 1, 2, 3, 4}, "bounds": [][]int{{0, 0, 100, 100}, {0, 0, 100, 100}, {0, 0, 100, 100}, {0, 0, 100, 100}, {0, 0, 100, 100}}, "styles": [][]int{{}, {6, 7}, {6, 7}, {6, 7}, {6, 7}}}}},
	})
	expected := json.RawMessage(`{"sku":"12345","zip":"01234","condition":"NEW","available":false,"items":["x"]}`)
	return env, contract, input, raw, expected
}

func TestCompositeAuthorityBoundaries(t *testing.T) {
	env, contract, _, _, _ := compositeDOMFixture()
	p := &interactive.CompositePagePolicy{Page: "results", Query: contract.Query, Projection: contract.Projection}
	for _, a := range contract.Assertions {
		p.Assertions = append(p.Assertions, interactive.CompositeAssertion{Field: a.Field, InputField: a.InputField, Constant: a.Constant, ArrayLength: a.ArrayLength})
	}
	env.InteractivePolicy = &interactive.Policy{ReadOnlyAssurance: true, ReadPage: true, Pages: map[string]string{}, Controls: map[string]interactive.Control{}, MaxCalls: 12, MaxTextBytes: 100, CompositePage: p}
	if err := validateInteractiveEnvironment(env); err != nil {
		t.Fatal(err)
	}
	spec := workflow.Spec{Mode: "interactive", Transport: "cua", ReadOnly: true, Operations: []string{"browser.navigate", "browser.json_snapshot"}, InteractivePolicySHA256: interactivePolicyHash(env)}
	a := Account{}
	if err := authorizeInteractive(a, env, "owner", spec); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*workflow.Spec){
		func(v *workflow.Spec) { v.RequiresAuth = true },
		func(v *workflow.Spec) { v.Mode = "hybrid" },
		func(v *workflow.Spec) { v.Operations = []string{"browser.navigate", "browser.snapshot"} },
		func(v *workflow.Spec) { v.InteractivePolicySHA256 = "stale-policy" },
	} {
		v := spec
		change(&v)
		if authorizeInteractive(a, env, "owner", v) == nil {
			t.Fatal("unsafe composite authority accepted")
		}
	}
	if _, err := authorizeHybrid(a, env, "owner", spec); err == nil {
		t.Fatal("composite hybrid accepted")
	}
	env.Profile = "named-profile"
	if validateInteractiveEnvironment(env) == nil {
		t.Fatal("persistent composite profile accepted")
	}
	env.Profile = ""
	s, _ := accountFixture(t)
	s.state.Environments["env-a"] = env
	a = s.state.Accounts["a"]
	a.EnvironmentID = "env-a"
	s.state.Accounts["a"] = a
	for _, op := range []string{"task.create", "schedule.create"} {
		if _, err := s.Call(context.Background(), "owner", op, map[string]any{"account_id": "a"}); err == nil || !strings.Contains(err.Error(), "tasks and schedules") {
			t.Fatalf("composite %s not fenced: %v", op, err)
		}
	}
}

func TestCompositeDOMRequiresQueryAndProjectedAssertions(t *testing.T) {
	env, contract, input, raw, expected := compositeDOMFixture()
	actual, err := projectCompositeDOM(raw, input, env.Origins, contract)
	if err != nil || !equalJSON(actual, expected) {
		t.Fatalf("unexpected projection: %s %v", actual, err)
	}
	for _, changed := range []json.RawMessage{json.RawMessage(`{"sku":"12346","zip":"01234"}`), json.RawMessage(`{"sku":"12345","zip":"01235"}`), json.RawMessage(`{"sku":"12345","sku":"12346","zip":"01234"}`)} {
		if _, err := projectCompositeDOM(raw, changed, env.Origins, contract); err == nil {
			t.Fatalf("wrong input accepted: %s", changed)
		}
	}
	bad := contract
	bad.Assertions = append([]compositeDOMAssertion(nil), contract.Assertions[:2]...)
	bad.Assertions[1].InputField = "sku"
	if _, err := projectCompositeDOM(raw, input, env.Origins, bad); err == nil {
		t.Fatal("unasserted input accepted")
	}
	bad = contract
	wrong := "USED"
	bad.Assertions = append([]compositeDOMAssertion(nil), contract.Assertions...)
	bad.Assertions[2].Constant = &wrong
	if _, err := projectCompositeDOM(raw, input, env.Origins, bad); err == nil {
		t.Fatal("wrong condition accepted")
	}
	bad = contract
	bad.Assertions = append([]compositeDOMAssertion(nil), contract.Assertions...)
	two := 2
	bad.Assertions[3].ArrayLength = &two
	if _, err := projectCompositeDOM(raw, input, env.Origins, bad); err == nil {
		t.Fatal("wrong array cardinality accepted")
	}
}

func TestMatchCompositeDOMRequiresFreshOwnedProtectedEvidence(t *testing.T) {
	s, _ := accountFixture(t)
	env, contract, input, raw, expected := compositeDOMFixture()
	created := time.Now().Add(-time.Minute)
	started := created.Add(time.Second)
	c := &Capture{Scope: collector.Scope{RunID: "r", AccountID: "a", EnvironmentID: env.ID, ProcessID: 123}, Browser: &cua.Browser{TargetID: "target"}, Observer: &collector.CDP{TargetID: "cdp-target", TargetType: "page"}}
	s.state.Captures["r"] = CaptureRecord{RunID: "r", AccountID: "a", EnvironmentID: env.ID, State: "running", BrowserTargetID: "target", ProcessID: 123, Started: started}
	ev, err := s.Evidence.Append(evidence.Event{RunID: "r", AccountID: "a", EnvironmentID: env.ID, Kind: "browser.composite_json", TargetID: "target", ProcessID: 123, Data: map[string]any{"method": "dom_structural", "cdp_target_id": "cdp-target"}}, raw)
	if err != nil {
		t.Fatal(err)
	}
	ref := "r/" + ev.ID
	if !s.matchCompositeDOM("a", env, c, ref, input, expected, created, contract) {
		t.Fatal("valid protected evidence refused")
	}
	if s.matchCompositeDOM("a", env, c, ref, input, json.RawMessage(`{"sku":"12345","zip":"01234","condition":"NEW","available":true}`), created, contract) {
		t.Fatal("forged expected outcome accepted")
	}
	if s.matchCompositeDOM("a", env, c, ref, json.RawMessage(`{"sku":"12346","zip":"01234"}`), expected, created, contract) {
		t.Fatal("wrong case input accepted")
	}
	if s.matchCompositeDOM("a", env, c, ref, input, expected, time.Now(), contract) {
		t.Fatal("capture older than workflow accepted")
	}
	c.Observer.TargetID = "foreign-cdp"
	if s.matchCompositeDOM("a", env, c, ref, input, expected, created, contract) {
		t.Fatal("wrong CDP target accepted")
	}
	c.Observer.TargetID = "cdp-target"
	c.Scope.ProcessID = 42
	if s.matchCompositeDOM("a", env, c, ref, input, expected, created, contract) {
		t.Fatal("wrong browser process accepted")
	}
	c.Scope.ProcessID = 123
	record := s.state.Captures["r"]
	record.BrowserTargetID = "foreign"
	s.state.Captures["r"] = record
	if s.matchCompositeDOM("a", env, c, ref, input, expected, created, contract) {
		t.Fatal("wrong target accepted")
	}
}

func TestCompositeDiscoveryRequiresCompletedProtectedCapture(t *testing.T) {
	s, _ := accountFixture(t)
	env, _, _, raw, _ := compositeDOMFixture()
	started := time.Now().Add(-time.Minute)
	record := CaptureRecord{RunID: "discovery", AccountID: "a", EnvironmentID: env.ID, State: "completed", BrowserTargetID: "target", ProcessID: 123, Started: started}
	s.state.Captures["discovery"] = record
	ev, err := s.Evidence.Append(evidence.Event{RunID: "discovery", AccountID: "a", EnvironmentID: env.ID, Kind: "browser.composite_json", TargetID: "target", ProcessID: 123, Data: map[string]any{"method": "dom_structural", "cdp_target_id": "cdp-target"}}, raw)
	if err != nil {
		t.Fatal(err)
	}
	spec := workflow.Spec{Evidence: []string{"discovery/" + ev.ID}}
	if err := s.requireCompositeDiscovery("a", env, spec); err != nil {
		t.Fatal(err)
	}
	record.State = "running"
	s.state.Captures["discovery"] = record
	if s.requireCompositeDiscovery("a", env, spec) == nil {
		t.Fatal("active discovery capture accepted")
	}
	record.State = "completed"
	record.CleanupError = "uncertain browser cleanup"
	s.state.Captures["discovery"] = record
	if s.requireCompositeDiscovery("a", env, spec) == nil {
		t.Fatal("unresolved cleanup accepted")
	}
	record.CleanupError = ""
	record.BrowserTargetID = "other"
	s.state.Captures["discovery"] = record
	if s.requireCompositeDiscovery("a", env, spec) == nil {
		t.Fatal("wrong discovery target accepted")
	}
}
