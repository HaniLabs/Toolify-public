package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/cua"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

func macReadEnv() Environment {
	e := macWorkflowEnv()
	e.MacWorkflowPolicy = nil
	e.DesktopPolicy = &DesktopPolicy{MaxCalls: 1, Fields: []DesktopField{
		{Key: "body", Name: "", Role: "AXTextArea", Match: "unique-role"},
		{Key: "title", Name: "Catalog", Role: "AXWindow", Attribute: "label"},
	}}
	return e
}

func macReadTree() cua.NativeSnapshot {
	tree := macTree()
	tree.Nodes[0].Role = "AXTextArea"
	tree.Nodes[0].Label = "changing body"
	tree.Nodes[0].Value = "changing body"
	n := tree.Nodes[0]
	n.Role, n.Label, n.Value, n.Token = "AXWindow", "Catalog", nil, "s12345678:0"
	tree.Nodes = append(tree.Nodes, n)
	return tree
}

func TestMacDesktopPolicyAuthorityAndLegacyHashes(t *testing.T) {
	env := macReadEnv()
	if err := validateEnvironment(env); err != nil {
		t.Fatal(err)
	}
	a := Account{Principals: []string{"agent"}, InteractiveOperations: map[string][]string{"agent": {desktopReadOperation}}}
	spec := workflow.Spec{Mode: "interactive", Transport: "cua", ReadOnly: true, Operations: []string{desktopReadOperation}, InteractivePolicySHA256: interactivePolicyHash(env)}
	if err := authorizeInteractive(a, env, "agent", spec); err != nil {
		t.Fatal(err)
	}
	if err := validateInteractiveAccess(a, env); err != nil {
		t.Fatal(err)
	}
	if authorizeInteractive(a, env, "foreign", spec) == nil {
		t.Fatal("missing grant admitted")
	}
	for _, change := range []func(*Environment){
		func(e *Environment) { e.DesktopPolicy.Fields[0].Attribute = "label" },
		func(e *Environment) { e.DesktopPolicy.Fields[0].Match = ""; e.DesktopPolicy.Fields[0].Name = "Fixed" },
		func(e *Environment) { e.DesktopPolicy.MaxCalls = 2 },
		func(e *Environment) { e.MacOS.WindowTitle = "Other" },
	} {
		changed := macReadEnv()
		change(&changed)
		if validateEnvironment(changed) != nil || authorizeInteractive(a, changed, "agent", spec) == nil {
			t.Fatal("policy change reused authority")
		}
	}
	for _, change := range []func(*Environment){
		func(e *Environment) { e.MacWorkflowPolicy = macWorkflowEnv().MacWorkflowPolicy },
		func(e *Environment) { e.AppleEventPolicy = &AppleEventPolicy{} },
		func(e *Environment) { e.DesktopPolicy.Fields[0].Name = "not empty" },
		func(e *Environment) { e.DesktopPolicy.Fields[0].Match = "first" },
		func(e *Environment) { e.DesktopPolicy.Fields[0].Attribute = "token" },
		func(e *Environment) { e.DesktopPolicy.Fields[0].Role = "AXButton" },
		func(e *Environment) { e.DesktopPolicy.Fields[1].Attribute = "value" },
		func(e *Environment) {
			e.DesktopPolicy.Fields = append(e.DesktopPolicy.Fields, DesktopField{Key: "alias", Role: "AXTextArea", Match: "unique-role", Attribute: "label"})
		},
	} {
		bad := macReadEnv()
		change(&bad)
		if validateEnvironment(bad) == nil {
			t.Fatal("invalid policy admitted", bad.DesktopPolicy)
		}
	}
	linux := desktopTestEnv()
	linux.DesktopPolicy.Fields[0].Attribute = "label"
	if validateDesktopPolicy(linux) == nil {
		t.Fatal("Mac extension changed Linux contract")
	}
	// Saved pre-extension policies must keep the same binding and field encoding.
	legacy := macWorkflowEnv()
	raw, _ := json.Marshal(map[string]any{"environment_id": legacy.ID, "macos": legacy.MacOS, "macos_policy": legacy.MacWorkflowPolicy})
	hash := sha256.Sum256(raw)
	if interactivePolicyHash(legacy) != hex.EncodeToString(hash[:]) {
		t.Fatal("legacy Mac hash changed")
	}
	raw, _ = json.Marshal(desktopTestEnv().DesktopPolicy.Fields[0])
	if string(raw) != `{"key":"name","name":"Name","role":"text_field"}` {
		t.Fatal("legacy Linux field encoding changed", string(raw))
	}
}

func TestMacDesktopProjectionDynamicLabelAndBounds(t *testing.T) {
	p := *macReadEnv().DesktopPolicy
	for _, body := range []string{"changing body", "updated\ncontent", ""} {
		tree := macReadTree()
		tree.Nodes[0].Label, tree.Nodes[0].Value = body, body
		got, err := projectMacDesktop(p, tree, []string{"body", "title"})
		want, _ := json.Marshal(map[string]string{"body": body, "title": "Catalog"})
		if err != nil || !sameDBusJSON(got, want) {
			t.Fatal(string(got), err)
		}
	}
	for _, keys := range [][]string{nil, {"body", "body"}, {"token"}} {
		if _, err := projectMacDesktop(p, macReadTree(), keys); err == nil {
			t.Fatal("invalid keys admitted", keys)
		}
	}
	for _, change := range []func(*cua.NativeSnapshot){
		func(s *cua.NativeSnapshot) { s.Truncated = true },
		func(s *cua.NativeSnapshot) { s.ScreenshotValid = false },
		func(s *cua.NativeSnapshot) { s.Nodes[0].Token = "" },
		func(s *cua.NativeSnapshot) { s.Nodes[0].Frame.X = 0 },
		func(s *cua.NativeSnapshot) { s.Nodes[0].Value = true },
		func(s *cua.NativeSnapshot) { s.Nodes[0].Value = strings.Repeat("a", 4097) },
		func(s *cua.NativeSnapshot) { s.Nodes[0].Value = "bad\x00value" },
		func(s *cua.NativeSnapshot) { s.Nodes[0].Value = string([]byte{0xff}) },
		func(s *cua.NativeSnapshot) {
			n := s.Nodes[0]
			n.Label = "different label"
			n.Frame.W = 0
			s.Nodes = append(s.Nodes, n)
		},
	} {
		tree := macReadTree()
		change(&tree)
		if _, err := projectMacDesktop(p, tree, []string{"body"}); err == nil {
			t.Fatal("unsafe or ambiguous observation admitted")
		}
	}
	p.Fields[0].Match = ""
	p.Fields[0].Name = "fixed"
	if _, err := projectMacDesktop(p, macReadTree(), []string{"body"}); err == nil {
		t.Fatal("exact selector fell back to role")
	}
}

func TestMacDesktopRefusesArgumentsBeforeObservation(t *testing.T) {
	s, err := New(t.TempDir(), "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	refs := []string{}
	var last json.RawMessage
	op := s.macDesktopOperation(Account{ID: "a"}, macReadEnv(), "missing", "owner", &refs, &last)
	for _, raw := range []string{`{}`, `{"fields":null}`, `{"fields":["body","body"]}`, `{"fields":["foreign"]}`, `{"fields":["body"],"role":"AXButton"}`, `{"fields":["body"],"fields":["title"]}`, `{"fields":[1]}`} {
		if _, err := op.Handle(context.Background(), []byte(raw)); err == nil || strings.Contains(err.Error(), "capture") {
			t.Fatal("bad arguments reached observation", raw, err)
		}
	}
	if len(refs) != 0 || last != nil {
		t.Fatal("invalid request acquired evidence")
	}
}
