package operation

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

func comparisonSample(run, input, value string) Sample {
	rows := chain(value)
	for i := range rows {
		rows[i].RunID = run
	}
	rows[0].Data["url"] = "http://fixture/prepare?q=" + input
	rows[0].Data["body"] = map[string]any{"password": "never-copy-secret", "fixed": "public-constant"}
	return Sample{run, rows}
}
func TestCompareRepeatedInputsAndIndependentDynamicState(t *testing.T) {
	samples := []Sample{comparisonSample("one", "blue", "selection-111111"), comparisonSample("two", "blue", "selection-222222"), comparisonSample("three", "green", "selection-333333")}
	c, err := CompareSamples(samples)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Operations) != 2 || len(c.Dependencies) != 1 || len(c.Dependencies[0].Runs) != 3 || c.Dependencies[0].Status != "inferred" {
		t.Fatal(c)
	}
	fields := map[string]FieldComparison{}
	for _, op := range c.Operations {
		for _, f := range op.Fields {
			fields[f.Path] = f
		}
	}
	q := fields["/q/0"]
	if q.Pattern != "differs_between_captures" || len(q.EqualSets) != 2 || strings.Join(q.EqualSets[0], ",") != "one,two" || q.Runs[0].Evidence[0] != "one/req-a" {
		t.Fatal(q)
	}
	if f := fields["/selection_id/0"]; f.Pattern != "differs_between_captures" || len(f.EqualSets) != 3 {
		t.Fatal(f)
	}
	if fields["/fixed"].Pattern != "same_observed_value" {
		t.Fatal(fields)
	}
	raw, _ := json.Marshal(c)
	for _, value := range []string{"blue", "green", "public-constant", "selection-111111", "never-copy-secret"} {
		if strings.Contains(string(raw), value) {
			t.Fatal("copied scalar value", value)
		}
	}
	if err = c.CheckSize(); err != nil {
		t.Fatal(err)
	}
}
func TestCompareDoesNotConstructCrossRunDependency(t *testing.T) {
	rows := chain("shared-public-value")
	a := Sample{"one", []evidence.Event{rows[0], rows[1], rows[3]}}
	b := Sample{"two", []evidence.Event{rows[2]}}
	for i := range a.Events {
		a.Events[i].RunID = a.RunID
	}
	for i := range b.Events {
		b.Events[i].RunID = b.RunID
	}
	c, err := CompareSamples([]Sample{a, b})
	if err != nil || len(c.Dependencies) != 0 {
		t.Fatal(c, err)
	}
	if len(c.Operations) != 2 || len(c.Operations[0].Missing) != 1 {
		t.Fatal(c)
	}
}
func TestCompareScopeBudgetsAndWithinRunVariation(t *testing.T) {
	a := comparisonSample("one", "blue", "selection-111111")
	b := comparisonSample("two", "green", "selection-222222")
	extra := a.Events[0]
	extra.ID = "extra"
	extra.RequestID = "extra"
	extra.Data = map[string]any{"resource_type": "XHR", "method": "GET", "url": "http://fixture/prepare?q=other"}
	a.Events = append(a.Events, extra)
	c, err := CompareSamples([]Sample{a, b})
	if err != nil {
		t.Fatal(err)
	}
	if c.Operations[0].Fields[0].Pattern != "varies_within_capture" {
		t.Fatal(c.Operations[0].Fields)
	}
	bad := b
	bad.Events = append([]evidence.Event{}, b.Events...)
	bad.Events[0].AccountID = "foreign"
	for _, samples := range [][]Sample{{a}, {a, a}, {a, bad}} {
		if _, err = CompareSamples(samples); err == nil {
			t.Fatal("invalid samples admitted")
		}
	}
	a.Events = nil
	for i := 0; i < 40; i++ {
		e := extra
		e.ID = fmt.Sprint(i)
		e.Data = map[string]any{"resource_type": "XHR", "method": "GET", "url": fmt.Sprintf("http://fixture/op%d?q=value", i)}
		a.Events = append(a.Events, e)
	}
	c, err = CompareSamples([]Sample{a, b})
	if err != nil || len(c.Operations) > 32 || c.Omitted["comparison operation budget"] == 0 {
		t.Fatal(c, err)
	}
}
