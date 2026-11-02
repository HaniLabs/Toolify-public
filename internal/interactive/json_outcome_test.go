package interactive

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestProjectJSONSelectsExactValuesAndPreservesNumbers(t *testing.T) {
	policy := JSONOutcome{Fields: map[string]JSONField{
		"city":     {Path: []string{"results", "0", "name"}},
		"latitude": {Path: []string{"results", "0", "latitude"}},
		"current":  {Path: []string{"current"}},
	}}
	raw := json.RawMessage(`{"generationtime_ms":0.12,"results":[{"name":"Boston","latitude":9007199254740993}],"current":{"temperature":0.10000000000000001,"time":"2026-10-27T12:00"}}`)
	got, err := ProjectJSON(policy, raw)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"city":"Boston","current":{"temperature":0.10000000000000001,"time":"2026-10-27T12:00"},"latitude":9007199254740993}`
	if string(got) != want {
		t.Fatalf("unexpected projection %s", got)
	}
}

func TestProjectJSONRejectsAmbiguousMalformedAndInvalidPaths(t *testing.T) {
	for _, tc := range []struct {
		name, raw string
		path      []string
	}{
		{"duplicate", `{"v":1,"v":2}`, []string{"v"}},
		{"nested duplicate", `{"v":{"x":1,"x":2}}`, []string{"v"}},
		{"trailing", `{"v":1} {"v":2}`, []string{"v"}},
		{"invalid", `{"v":`, []string{"v"}},
		{"missing", `{"v":1}`, []string{"missing"}},
		{"scalar", `{"v":1}`, []string{"v", "x"}},
		{"array out of range", `{"v":[1]}`, []string{"v", "1"}},
		{"array leading zero", `{"v":[1]}`, []string{"v", "00"}},
		{"array negative", `{"v":[1]}`, []string{"v", "-1"}},
		{"array exponent", `{"v":[1]}`, []string{"v", "1e0"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ProjectJSON(JSONOutcome{Fields: map[string]JSONField{"out": {Path: tc.path}}}, json.RawMessage(tc.raw)); err == nil {
				t.Fatal("invalid source or path accepted")
			}
		})
	}
}

func TestProjectJSONRejectsInvalidUnicodeWithoutChangingValidStrings(t *testing.T) {
	policy := JSONOutcome{Fields: map[string]JSONField{"out": {Path: []string{"v"}}}}
	for _, raw := range [][]byte{
		append(append([]byte(`{"v":"`), 0xff), []byte(`"}`)...),
		[]byte(`{"v":"\ud800"}`),
		[]byte(`{"v":"\udc00"}`),
	} {
		if _, err := ProjectJSON(policy, raw); err == nil {
			t.Fatal("invalid Unicode accepted")
		}
	}
	for _, raw := range [][]byte{[]byte(`{"v":"\ud83d\ude00"}`), []byte(`{"v":"\\ud800"}`)} {
		if _, err := ProjectJSON(policy, raw); err != nil {
			t.Fatalf("valid Unicode refused: %v", err)
		}
	}
}

func TestJSONOutcomePolicyAndResourceBounds(t *testing.T) {
	for _, policy := range []JSONOutcome{
		{}, {Fields: map[string]JSONField{"out": {}}},
		{Fields: map[string]JSONField{"bad name": {Path: []string{"x"}}}},
		{Fields: map[string]JSONField{"out": {Path: []string{""}}}},
		{Fields: map[string]JSONField{"out": {Path: []string{strings.Repeat("x", 201)}}}},
		{Fields: map[string]JSONField{"out": {Path: make([]string, 13)}}},
	} {
		if ValidateJSONOutcome(policy) == nil {
			t.Fatalf("invalid policy accepted: %+v", policy)
		}
	}
	policy := JSONOutcome{Fields: map[string]JSONField{"value": {Path: []string{}}}}
	if _, err := ProjectJSON(policy, json.RawMessage(`1`)); err != nil {
		t.Fatal(err)
	}
	if _, err := ProjectJSON(policy, json.RawMessage(`"`+strings.Repeat("a", 65536)+`"`)); err == nil {
		t.Fatal("oversized source accepted")
	}
	if _, err := ProjectJSON(policy, json.RawMessage(strings.Repeat("[", 34)+`0`+strings.Repeat("]", 34))); err == nil {
		t.Fatal("excessive depth accepted")
	}
}
