package operation

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

func event(kind, id, rid string, seq uint64, stamp float64, data map[string]any) evidence.Event {
	return evidence.Event{ID: id, AccountID: "a", EnvironmentID: "env", RunID: "run", ProcessID: 10, RequestID: rid, Sequence: seq, Kind: kind, Clock: evidence.Clock{Source: "cdp-monotonic", Unit: "seconds", Value: stamp}, Data: data}
}
func chain(value string) []evidence.Event {
	return []evidence.Event{
		event("Network.requestWillBeSent", "req-a", "a", 1, 1, map[string]any{"url": "http://fixture/prepare?q=blue", "method": "GET", "resource_type": "Fetch"}),
		event("Network.responseReceived", "resp-a", "a", 2, 2, map[string]any{"status": float64(200)}),
		event("Network.requestWillBeSent", "req-b", "b", 3, 3, map[string]any{"url": "http://fixture/result?selection_id=" + value, "method": "GET", "resource_type": "Fetch"}),
		// Extraction arrives after the dependent request. Source-clock response order
		// is still usable as inferred evidence, without inventing body-availability time.
		event("Network.body", "body-a", "a", 4, 4, map[string]any{"body": map[string]any{"selection_id": value}}),
	}
}
func TestResponseDependencyLateExtractionAndFreshValues(t *testing.T) {
	rows := chain("selection-123456")
	second := chain("selection-654321")
	for i := range second {
		second[i].ID += "-2"
		second[i].RequestID += "-2"
		second[i].Sequence += 10
		second[i].Clock.Value += 10
	}
	result := Analyze(append(rows, second...))
	if len(result.Dependencies) != 1 {
		t.Fatal(result)
	}
	d := result.Dependencies[0]
	if d.Status != "inferred" || d.DistinctValues != 2 || len(d.Matches) != 2 || d.SourcePath != "/selection_id" || d.TargetPath != "/selection_id/0" || d.Matches[0].SourceBody != "run/body-a" {
		t.Fatal(d)
	}
	b, _ := json.Marshal(d)
	if strings.Contains(string(b), "selection-123456") {
		t.Fatal("dependency copied raw matching value")
	}
}
func TestDependenciesRefuseUnorderedCrossScopeRedactedAndAmbiguous(t *testing.T) {
	for _, change := range []string{"account", "run", "environment", "process", "target", "observer-session", "response-target", "body-session", "missing-process", "clock", "reverse", "short", "redacted", "failed-response", "redirect-reuse", "missing-body"} {
		t.Run(change, func(t *testing.T) {
			rows := chain("selection-123456")
			switch change {
			case "account":
				rows[2].AccountID = "other"
			case "run":
				rows[2].RunID = "other"
			case "environment":
				rows[2].EnvironmentID = "other"
			case "process":
				rows[2].ProcessID = 11
			case "target":
				rows[2].TargetID = "other"
			case "observer-session":
				rows[2].SessionID = "other"
			case "response-target":
				rows[1].TargetID = "other"
			case "body-session":
				rows[3].SessionID = "other"
			case "missing-process":
				for i := range rows {
					rows[i].ProcessID = 0
				}
			case "clock":
				rows[1].Clock.Source = "host-wall"
			case "reverse":
				rows[1].Clock.Value = 4
			case "short":
				rows = chain("1")
			case "redacted":
				rows[3].Data["body"] = map[string]any{"api_token": "selection-123456"}
			case "failed-response":
				rows[1].Data["status"] = float64(401)
			case "redirect-reuse":
				rows = append(rows, rows[0])
			case "missing-body":
				rows = rows[:3]
			}
			if d := Analyze(rows).Dependencies; len(d) != 0 {
				t.Fatal("false prerequisite", d)
			}
		})
	}
}
func TestNestedBodyVariationsAndBoundedPartialCoverage(t *testing.T) {
	rows := []evidence.Event{}
	for i, value := range []string{"1", "2"} {
		rows = append(rows, event("Network.requestWillBeSent", fmt.Sprint(i), fmt.Sprint(i), uint64(i+1), float64(i+1), map[string]any{"url": "http://fixture/reserve", "method": "POST", "resource_type": "Fetch", "body": map[string]any{"order": map[string]any{"quantity": value, "password": "secret-value"}, "a/b~c": true}}))
	}
	result := Analyze(rows)
	if len(result.Candidates) != 1 {
		t.Fatal(result)
	}
	fields := result.Candidates[0].Fields
	if len(fields) != 2 || fields[0].Path != "/a~1b~0c" || fields[1].Path != "/order/quantity" || !fields[1].Variable || fields[1].DistinctValues != 2 {
		t.Fatal(fields)
	}
	raw, _ := json.Marshal(result)
	if strings.Contains(string(raw), "secret-value") {
		t.Fatal("secret appeared")
	}
	if result.Omitted["redacted or unsupported field"] == 0 {
		t.Fatal("missing redaction coverage")
	}
	for i := 0; i < 100; i++ {
		rows = append(rows, event("Network.requestWillBeSent", fmt.Sprint(i+10), fmt.Sprint(i+10), uint64(i+10), float64(i+10), map[string]any{"url": fmt.Sprintf("http://fixture/op%d?q=%s", i, strings.Repeat("x", 1000)), "method": "GET", "resource_type": "Fetch"}))
	}
	result = Analyze(rows)
	if !result.Truncated || len(result.Candidates) > 64 || result.Omitted["operation budget"] == 0 || result.Omitted["query value budget"] == 0 {
		t.Fatal(result.Omitted)
	}
}
func TestCommonValueKeepsMultiplePossibleSources(t *testing.T) {
	rows := chain("same-value-1234")
	extra := chain("same-value-1234")
	extra[0].ID = "req-extra"
	extra[0].RequestID = "extra"
	extra[0].Data["url"] = "http://fixture/other"
	extra[1].ID = "resp-extra"
	extra[1].RequestID = "extra"
	extra[3].ID = "body-extra"
	extra[3].RequestID = "extra"
	rows = append(rows, extra[0], extra[1], extra[3])
	result := Analyze(rows)
	if len(result.Dependencies) != 2 {
		t.Fatal("ambiguous match silently selected one producer", result.Dependencies)
	}
	for _, d := range result.Dependencies {
		if d.Status != "inferred" {
			t.Fatal(d)
		}
	}
}

func TestDependenciesKeepSameRequestIDsSeparateAcrossTargets(t *testing.T) {
	rows := chain("selection-123456")
	second := chain("selection-654321")
	for i := range rows {
		rows[i].TargetID = "page"
	}
	for i := range second {
		second[i].TargetID = "worker"
		second[i].SessionID = "child"
		second[i].ID += "-child"
		second[i].Sequence += 10
	}
	result := Analyze(append(rows, second...))
	if len(result.Dependencies) != 1 || len(result.Dependencies[0].Matches) != 2 {
		t.Fatal("cross-target request-ID collision", result)
	}
}
