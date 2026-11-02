package service

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/cua"
)

func macFieldsEnv() Environment {
	e := macWorkflowEnv()
	e.MacWorkflowPolicy.Outcome = MacSelector{}
	e.MacWorkflowPolicy.OutcomeFields = map[string]MacOutcomeField{
		"query":       {Name: "Matched query", Role: "AXStaticText", Type: "text"},
		"total_stock": {Name: "Stock", Role: "AXStaticText", Type: "integer"},
	}
	return e
}
func macFieldsTree() cua.NativeSnapshot {
	tree := macTree()
	tree.Nodes[0].Label = "Matched query"
	tree.Nodes[0].Value = "blue"
	n := tree.Nodes[0]
	n.Label = "Stock"
	n.Value = "19"
	n.Token = "s12345678:2"
	n.Frame.Y += 45
	tree.Nodes = append(tree.Nodes, n)
	return tree
}
func TestMacFieldsPolicyAndImmutableBinding(t *testing.T) {
	e := macFieldsEnv()
	if err := validateMacPolicy(e); err != nil {
		t.Fatal(err)
	}
	hash := interactivePolicyHash(e)
	for _, change := range []func(*MacWorkflowPolicy){
		func(p *MacWorkflowPolicy) { p.Outcome = MacSelector{"Result", "AXStaticText"} },
		func(p *MacWorkflowPolicy) {
			p.OutcomeFields["query"] = MacOutcomeField{"Matched query", "AXStaticText", "integer"}
		},
		func(p *MacWorkflowPolicy) { p.OutcomeFields["total_stock"] = p.OutcomeFields["query"] },
		func(p *MacWorkflowPolicy) {
			p.OutcomeFields["query"] = MacOutcomeField{p.Input.Name, p.Input.Role, "text"}
		},
		func(p *MacWorkflowPolicy) {
			p.OutcomeFields["total_stock"] = MacOutcomeField{"Stock", "AXStaticText", "number"}
		},
		func(p *MacWorkflowPolicy) {
			p.OutcomeFields["bad key"] = MacOutcomeField{"Other", "AXStaticText", "text"}
		},
		func(p *MacWorkflowPolicy) { p.OutcomeFields = map[string]MacOutcomeField{} },
	} {
		bad := macFieldsEnv()
		change(bad.MacWorkflowPolicy)
		if validateMacPolicy(bad) == nil {
			t.Fatal("invalid field policy accepted", bad.MacWorkflowPolicy)
		}
	}
	e.MacWorkflowPolicy.OutcomeFields["total_stock"] = MacOutcomeField{"Different", "AXStaticText", "integer"}
	if interactivePolicyHash(e) == hash {
		t.Fatal("field change absent from authority binding")
	}
	raw, _ := json.Marshal(macFieldsEnv().MacWorkflowPolicy)
	if strings.Contains(string(raw), `"outcome":`) {
		t.Fatal("field policy emitted conflicting JSON selector", string(raw))
	}
}
func TestMacFieldsProjectionRejectsAmbiguityAndMalformedValues(t *testing.T) {
	p := *macFieldsEnv().MacWorkflowPolicy
	result, err := projectMacJSON(p, macFieldsTree())
	if err != nil || !sameDBusJSON(result, []byte(`{"query":"blue","total_stock":19}`)) || macResultMatchesArgument(p, result, "red") {
		t.Fatal(string(result), err)
	}
	for _, value := range []any{"019", "+19", "19.0", " 19", "19 units", "", "9007199254740992", "-9007199254740992", true, nil} {
		tree := macFieldsTree()
		tree.Nodes[1].Value = value
		if _, err := projectMacJSON(p, tree); err == nil {
			t.Fatal("invalid integer accepted", value)
		}
	}
	for _, change := range []func(*cua.NativeSnapshot){
		func(t *cua.NativeSnapshot) { t.Truncated = true },
		func(t *cua.NativeSnapshot) { t.ScreenshotValid = false },
		func(t *cua.NativeSnapshot) { t.Nodes = t.Nodes[:1] },
		func(t *cua.NativeSnapshot) { n := t.Nodes[1]; n.Frame.W = 0; t.Nodes = append(t.Nodes, n) },
		func(t *cua.NativeSnapshot) { t.Nodes[1].Frame.X = 0 },
		func(t *cua.NativeSnapshot) { t.Nodes[0].Value = strings.Repeat("x", 4097) },
		func(t *cua.NativeSnapshot) { t.Nodes[0].Value = "bad\x00value" },
		func(t *cua.NativeSnapshot) { t.Nodes[0].Value = string([]byte{0xff}) },
	} {
		tree := macFieldsTree()
		change(&tree)
		if _, err := projectMacJSON(p, tree); err == nil {
			t.Fatal("invalid observation accepted")
		}
	}
	// Preserve text verbatim and exact integers at both supported bounds.
	for _, number := range []string{"0", "-1", "9007199254740991", "-9007199254740991"} {
		tree := macFieldsTree()
		tree.Nodes[0].Value = " blue "
		tree.Nodes[1].Value = number
		raw, err := projectMacJSON(p, tree)
		if err != nil || !macResultMatchesArgument(p, raw, " blue ") {
			t.Fatal(string(raw), err)
		}
	}
}

func TestMacFieldsBoundsIncludeSerializedProjection(t *testing.T) {
	env := macFieldsEnv()
	p := env.MacWorkflowPolicy
	tree := macFieldsTree()
	for i := 0; i < 15; i++ {
		key := string(rune('a' + i))
		p.OutcomeFields[key] = MacOutcomeField{Name: key, Role: "AXStaticText", Type: "text"}
	}
	if validateMacPolicy(env) == nil {
		t.Fatal("seventeen fields admitted")
	}
	delete(p.OutcomeFields, "total_stock")
	if err := validateMacPolicy(env); err != nil {
		t.Fatal(err)
	}
	tree.Nodes = tree.Nodes[:1]
	for i := 0; i < 15; i++ {
		key := string(rune('a' + i))
		n := tree.Nodes[0]
		n.Label = key
		n.Token = "token-" + key
		n.Value = strings.Repeat("<", 4096)
		tree.Nodes = append(tree.Nodes, n)
	}
	if _, err := projectMacJSON(*p, tree); err == nil || !strings.Contains(err.Error(), "64 KiB") {
		t.Fatal("serialized projection cap not enforced", err)
	}
}
