package interactive

import (
	"encoding/json"
	"strings"
	"testing"
)

func textProjection() TextOutcome {
	return TextOutcome{Page: "catalog", Fields: map[string]TextField{"query": {Prefix: "Query: ", Type: "text"}, "stock": {Prefix: "Stock: ", Suffix: " units", Type: "integer"}}}
}
func TestTextOutcomeExactTypedProjection(t *testing.T) {
	o := textProjection()
	got, err := ProjectText(o, []string{"Catalog", "Query: green", "Stock: 12 units"})
	if err != nil || string(got) != `{"query":"green","stock":12}` {
		t.Fatal(string(got), err)
	}
	for _, nodes := range [][]string{
		{"Query: green"},
		{"Query: green", "Stock: 12 units", "Stock: 12 units"},
		{"Query: green", "Stock: 12 units", "Stock: invalid units"},
		{"Query: green", "Stock: 12.0 units"},
		{"Query: green", "Stock: +12 units"},
		{"Query: green", "Stock: 012 units"},
		{"Query: green", "Stock:  12 units"},
		{"Query: green", "Stock: 9007199254740992 units"},
		{"Query: " + strings.Repeat("x", 4096), "Stock: 12 units"},
	} {
		if _, err := ProjectText(o, nodes); err == nil {
			t.Fatal("ambiguous/missing/invalid outcome accepted", nodes)
		}
	}
	o.Fields["alias"] = TextField{Prefix: "Query:", Type: "text"}
	if _, err := ProjectText(o, []string{"Query: green", "Stock: 12 units"}); err == nil {
		t.Fatal("one node supplied multiple fields")
	}
}
func TestTextOutcomePolicyValidationAndCopy(t *testing.T) {
	p := Policy{ReadOnlyAssurance: true, ReadPage: true, Pages: map[string]string{"catalog": "http://127.0.0.1:7320/"}, MaxCalls: 10, MaxTextBytes: 200}
	o := textProjection()
	p.TextOutcome = &o
	copied, err := normalize(p)
	if err != nil {
		t.Fatal(err)
	}
	p.TextOutcome.Fields["query"] = TextField{Prefix: "changed", Type: "text"}
	if copied.TextOutcome.Fields["query"].Prefix != "Query: " {
		t.Fatal("outcome policy mutated underneath run")
	}
	for _, raw := range []string{
		`{"page":"catalog","fields":{}}`,
		`{"page":"foreign","fields":{"x":{"prefix":"X: ","type":"text"}}}`,
		`{"page":"catalog","fields":{"x":{"prefix":"","type":"text"}}}`,
		`{"page":"catalog","fields":{"x":{"prefix":"X: ","type":"float"}}}`,
		`{"page":"catalog","fields":{"x":{"prefix":"X: ","type":"text"},"y":{"prefix":"X: ","type":"integer"}}}`,
	} {
		var bad TextOutcome
		if json.Unmarshal([]byte(raw), &bad) != nil {
			t.Fatal("bad test")
		}
		p.TextOutcome = &bad
		if Validate(p) == nil {
			t.Fatal("invalid outcome policy accepted", raw)
		}
	}
	raw := `{"text_outcome":{"page":"catalog","fields":{"x":{"prefix":"X: ","type":"text","script":"untrusted"}}}}`
	if json.Unmarshal([]byte(raw), &p) == nil {
		t.Fatal("unknown outcome authority ignored")
	}
}

func listProjection() TextOutcome {
	return TextOutcome{Page: "catalog", Fields: map[string]TextField{
		"count":  {Prefix: "Count: ", Type: "integer"},
		"names":  {Prefix: "Name: ", Type: "text_list", CountField: "count", MaxItems: 20},
		"stocks": {Prefix: "Stock: ", Type: "integer_list", CountField: "count", MaxItems: 20},
	}}
}
func TestListOutcomeOrderEmptyAndDuplicateValues(t *testing.T) {
	for _, tc := range []struct {
		nodes []string
		want  string
	}{
		{[]string{"Count: 2", "Name: blue", "Stock: 7", "Name: green", "Stock: 3"}, `{"count":2,"names":["blue","green"],"stocks":[7,3]}`},
		{[]string{"Count: 2", "Name: blue", "Stock: 7", "Name: blue", "Stock: 7"}, `{"count":2,"names":["blue","blue"],"stocks":[7,7]}`},
		{[]string{"Count: 0"}, `{"count":0,"names":[],"stocks":[]}`},
	} {
		got, err := ProjectText(listProjection(), tc.nodes)
		if err != nil || string(got) != tc.want {
			t.Fatal(string(got), err)
		}
	}
}
func TestListOutcomeRejectsIncompleteAndInvalidObservations(t *testing.T) {
	for _, nodes := range [][]string{
		{"Count: 1", "Name: blue"},
		{"Count: 0", "Name: blue"},
		{"Count: -1"},
		{"Count: 21"},
		{"Count: 1", "Count: 1", "Name: blue", "Stock: 7"},
		{"Count: 1", "Name: blue", "Name: green", "Stock: 7"},
		{"Count: 1", "Name: blue", "Stock: 07"},
		{"Count: 1", "Name: blue", "Stock: 9007199254740992"},
		{"Count: 1", "Name: " + strings.Repeat("x", 4096), "Stock: 7"},
	} {
		if _, err := ProjectText(listProjection(), nodes); err == nil {
			t.Fatal("invalid list accepted", nodes)
		}
	}
	o := listProjection()
	o.Fields["alias"] = TextField{Prefix: "Name:", Type: "text_list", CountField: "count", MaxItems: 20}
	if _, err := ProjectText(o, []string{"Count: 1", "Name: blue", "Stock: 7"}); err == nil {
		t.Fatal("shared list node accepted")
	}
	o = listProjection()
	nodes := []string{"Count: 20"}
	for i := 0; i < 20; i++ {
		nodes = append(nodes, "Name: "+strings.Repeat("x", 4000), "Stock: 1")
	}
	if _, err := ProjectText(o, nodes); err == nil {
		t.Fatal("oversized total accepted")
	}
}
func TestListOutcomePolicyRequiresBoundedScalarCount(t *testing.T) {
	for _, f := range []TextField{
		{Prefix: "Name: ", Type: "text_list", MaxItems: 20},
		{Prefix: "Name: ", Type: "text_list", CountField: "names", MaxItems: 20},
		{Prefix: "Name: ", Type: "text_list", CountField: "stocks", MaxItems: 20},
		{Prefix: "Name: ", Type: "text_list", CountField: "count"},
		{Prefix: "Name: ", Type: "text_list", CountField: "count", MaxItems: 101},
		{Prefix: "Name: ", Type: "text", CountField: "count", MaxItems: 20},
	} {
		o := listProjection()
		o.Fields["names"] = f
		if validateTextOutcome(o) == nil {
			t.Fatal("invalid list policy accepted", f)
		}
	}
}
