package operation

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

func proxyFixture(id int, path, body string, started float64) ProxyObservation {
	flow := fmt.Sprintf("00000000-0000-0000-0000-%012d", id)
	raw, _ := json.Marshal(map[string]any{"flow_id": flow, "url": "http://10.0.2.2:7345" + path, "origin": "http://10.0.2.2:7345", "method": "GET", "status": 200, "started": started, "finished": started + .1, "request": map[string]any{"body_base64": []byte{}}, "response": map[string]any{"body_base64": []byte(body), "headers": [][]string{{"ignored", "private-header"}}}})
	return ProxyObservation{Event: evidence.Event{ID: fmt.Sprint(id), Sequence: uint64(id), RunID: "run", AccountID: "a", EnvironmentID: "env", Kind: "network.http.flow", RequestID: flow, TargetType: "http-proxy", TargetID: "127.0.0.1:12345", Clock: evidence.Clock{Source: "mitmproxy-host-wall", Unit: "unix-seconds", Value: started}}, Raw: raw}
}
func TestProxyDiscoveryFieldsAndDependencies(t *testing.T) {
	rows := []ProxyObservation{proxyFixture(1, "/select?q=tea", `{"selection_id":"public-selection-one","token":"credential-secret-one"}`, 1), proxyFixture(2, "/result?id=public-selection-one&token=credential-secret-one", `{"total":8}`, 2), proxyFixture(3, "/select?q=coffee", `{"selection_id":"public-selection-two"}`, 3), proxyFixture(4, "/result?id=public-selection-two", `{"total":5}`, 4)}
	a := AnalyzeProxy(rows)
	if len(a.Candidates) != 2 || len(a.Dependencies) != 1 || a.Dependencies[0].DistinctValues != 2 || len(a.Dependencies[0].Matches) != 2 {
		t.Fatalf("unexpected analysis %+v", a)
	}
	if a.Dependencies[0].SourcePath != "/selection_id" || a.Dependencies[0].TargetPath != "/id/0" || a.Dependencies[0].Status != "inferred" {
		t.Fatal(a.Dependencies)
	}
	raw, _ := json.Marshal(a)
	for _, value := range []string{"public-selection-one", "public-selection-two", "credential-secret-one", "private-header"} {
		if strings.Contains(string(raw), value) {
			t.Fatal("value escaped analysis")
		}
	}
	found := false
	for _, c := range a.Candidates {
		for _, f := range c.Fields {
			if f.Path == "/q/0" && f.Variable && f.DistinctValues == 2 {
				found = true
			}
		}
	}
	if !found {
		t.Fatal("query variation missing")
	}
}
func TestProxyDependencyScopeClockAndAmbiguity(t *testing.T) {
	source := proxyFixture(1, "/select?q=tea", `{"id":"public-selection-one"}`, 1)
	target := proxyFixture(2, "/result?id=public-selection-one", `{}`, 2)
	for _, change := range []func(*ProxyObservation){func(v *ProxyObservation) { v.Event.AccountID = "other" }, func(v *ProxyObservation) { v.Event.EnvironmentID = "other" }, func(v *ProxyObservation) { v.Event.RunID = "other" }, func(v *ProxyObservation) { v.Event.TargetID = "other" }, func(v *ProxyObservation) { v.Event.Clock.Source = "unknown" }} {
		v := target
		change(&v)
		if len(AnalyzeProxy([]ProxyObservation{source, v}).Dependencies) != 0 {
			t.Fatal("scope crossed")
		}
	}
	early := proxyFixture(2, "/result?id=public-selection-one", `{}`, .5)
	if len(AnalyzeProxy([]ProxyObservation{source, early}).Dependencies) != 0 {
		t.Fatal("wrong source ordering")
	}
	if len(AnalyzeProxy([]ProxyObservation{source, source, target}).Dependencies) != 0 {
		t.Fatal("duplicate flow admitted")
	}
	// Receipt order is independent of source ordering; no invented process ID is needed.
	source.Event.Sequence = 9
	if len(AnalyzeProxy([]ProxyObservation{target, source}).Dependencies) != 1 {
		t.Fatal("receipt order replaced source ordering")
	}
}
func TestProxyBudgetsAndMissingEvidence(t *testing.T) {
	rows := make([]ProxyObservation, 257)
	for i := range rows {
		rows[i] = proxyFixture(i+1, fmt.Sprintf("/endpoint/%d?q=value", i), `not-json`, float64(i+1))
	}
	a := AnalyzeProxy(rows)
	if !a.Truncated || len(a.Candidates) != 64 || a.Omitted["flow budget"] != 1 || a.Omitted["operation budget"] == 0 || a.Omitted["non-JSON body"] == 0 {
		t.Fatal("bounds/omissions absent", a.Omitted)
	}
	bad := proxyFixture(1, "/select", `{}`, 1)
	bad.Event.RequestID = "different"
	if len(AnalyzeProxy([]ProxyObservation{bad}).Candidates) != 0 {
		t.Fatal("unbound raw identity admitted")
	}
}

func TestProxyMalformedQueryReported(t *testing.T) {
	a := AnalyzeProxy([]ProxyObservation{proxyFixture(1, "/select?id=%zz", `{}`, 1)})
	if !a.Truncated || a.Omitted["invalid query encoding"] != 1 || len(a.Candidates) != 0 {
		t.Fatal(a)
	}
}
