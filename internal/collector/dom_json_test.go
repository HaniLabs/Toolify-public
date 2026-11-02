package collector

import (
	"encoding/json"
	"testing"
)

const jsonPage = "https://example.test/api?x=1"

func jsonDOM(text string) map[string]any {
	return map[string]any{
		"strings": []string{jsonPage, "#document", "HTML", "BODY", "PRE", "#text", "block", "visible", text},
		"documents": []any{map[string]any{
			"documentURL": 0, "baseURL": 0,
			"nodes":  map[string]any{"parentIndex": []int{-1, 0, 1, 2, 3}, "nodeType": []int{9, 1, 1, 1, 3}, "nodeName": []int{1, 2, 3, 4, 5}, "nodeValue": []int{-1, -1, -1, -1, 8}},
			"layout": map[string]any{"nodeIndex": []int{0, 1, 2, 3, 4}, "bounds": [][]int{{0, 0, 100, 100}, {0, 0, 100, 100}, {0, 0, 100, 100}, {0, 0, 100, 100}, {0, 0, 100, 100}}, "styles": [][]int{{}, {6, 7}, {6, 7}, {6, 7}, {6, 7}}},
		}},
	}
}

func projectDOMFixture(t *testing.T, v map[string]any) (json.RawMessage, error) {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return ProjectDOMJSON(raw, jsonPage)
}

func TestProjectDOMJSONCompleteAndExact(t *testing.T) {
	const text = `{"n":9007199254740993,"value":"ok"}`
	out, err := projectDOMFixture(t, jsonDOM(text))
	if err != nil || string(out) != text {
		t.Fatalf("got %s, %v", out, err)
	}
}

func TestProjectDOMJSONRefusesMissingHiddenDuplicateOrAmbiguous(t *testing.T) {
	for _, badJSON := range []string{`{"a":1,"a":2}`, `{"a":`, `{"a":1} {"b":2}`} {
		if _, err := projectDOMFixture(t, jsonDOM(badJSON)); err == nil {
			t.Fatalf("accepted %s", badJSON)
		}
	}
	bad := jsonDOM(`{"a":1}`)
	d := bad["documents"].([]any)[0].(map[string]any)
	layout := d["layout"].(map[string]any)
	layout["bounds"] = [][]int{{0, 0, 100, 100}, {0, 0, 100, 100}, {0, 0, 100, 100}, {0, 0, 0, 0}, {0, 0, 100, 100}}
	if _, err := projectDOMFixture(t, bad); err == nil {
		t.Fatal("accepted hidden PRE")
	}
	bad = jsonDOM(`{"a":1}`)
	d = bad["documents"].([]any)[0].(map[string]any)
	layout = d["layout"].(map[string]any)
	layout["nodeIndex"] = []int{0, 1, 2, 3, 3}
	if _, err := projectDOMFixture(t, bad); err == nil {
		t.Fatal("accepted duplicate layout")
	}
	bad = jsonDOM(`{"a":1}`)
	d = bad["documents"].([]any)[0].(map[string]any)
	d["documentURL"] = 1
	if _, err := projectDOMFixture(t, bad); err == nil {
		t.Fatal("accepted wrong document")
	}
	bad = jsonDOM(`{"a":1}`)
	d = bad["documents"].([]any)[0].(map[string]any)
	nodes := d["nodes"].(map[string]any)
	nodes["parentIndex"] = []int{-1, 0, 1, 2, 2}
	if _, err := projectDOMFixture(t, bad); err == nil {
		t.Fatal("accepted missing JSON text")
	}
	bad = jsonDOM(`{"a":1}`)
	bad["documents"] = []any{bad["documents"].([]any)[0], bad["documents"].([]any)[0]}
	if _, err := projectDOMFixture(t, bad); err == nil {
		t.Fatal("accepted extra frame")
	}
}

func TestProjectDOMJSONRejectsNoncontiguousLaterDescendant(t *testing.T) {
	bad := jsonDOM(`{"a":1}`)
	d := bad["documents"].([]any)[0].(map[string]any)
	nodes := d["nodes"].(map[string]any)
	// Parent indices are topological, but node 6 is a late PRE child after
	// unrelated sibling node 5. A prefix-only traversal would miss it.
	nodes["parentIndex"] = []int{-1, 0, 1, 2, 3, 2, 3}
	nodes["nodeType"] = []int{9, 1, 1, 1, 3, 1, 3}
	nodes["nodeName"] = []int{1, 2, 3, 4, 5, 3, 5}
	nodes["nodeValue"] = []int{-1, -1, -1, -1, 8, -1, 8}
	layout := d["layout"].(map[string]any)
	layout["nodeIndex"] = []int{0, 1, 2, 3, 4, 5, 6}
	layout["bounds"] = [][]int{{0, 0, 100, 100}, {0, 0, 100, 100}, {0, 0, 100, 100}, {0, 0, 100, 100}, {0, 0, 100, 100}, {0, 0, 100, 100}, {0, 0, 100, 100}}
	layout["styles"] = [][]int{{}, {6, 7}, {6, 7}, {6, 7}, {6, 7}, {6, 7}, {6, 7}}
	if _, err := projectDOMFixture(t, bad); err == nil {
		t.Fatal("accepted a noncontiguous extra PRE descendant")
	}
}
