package service

import (
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/cua"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/nativebroker"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

type MacSelector struct {
	Name string `json:"name"`
	Role string `json:"role"`
}

type MacOutcomeField struct {
	Name string `json:"name"`
	Role string `json:"role"`
	Type string `json:"type"`
}

// The owner asserts that this fixed UI operation only reads business state.
// Input editing and pressing a control are still UI mutations, not an app API.
type MacWorkflowPolicy struct {
	Operation         string                     `json:"operation"`
	Argument          string                     `json:"argument"`
	Input             MacSelector                `json:"input"`
	Submit            MacSelector                `json:"submit"`
	Outcome           MacSelector                `json:"outcome,omitzero"`
	OutcomeFields     map[string]MacOutcomeField `json:"outcome_fields,omitempty"`
	OutcomeArgument   string                     `json:"outcome_argument"`
	MaxInputBytes     int                        `json:"max_input_bytes"`
	MaxCalls          int                        `json:"max_calls"`
	ReadOnlyAssurance string                     `json:"read_only_assurance"`
}

func validateMacPolicy(env Environment) error {
	p := env.MacWorkflowPolicy
	if p == nil {
		return nil
	}
	if env.Kind != "macos-native" || env.MacOS == nil || !nativebroker.ValidID(p.Operation) || !desktopFieldKey.MatchString(p.Argument) || !desktopFieldKey.MatchString(p.OutcomeArgument) || p.MaxInputBytes < 1 || p.MaxInputBytes > 4096 || p.MaxCalls < 1 || p.MaxCalls > 4 || len(strings.TrimSpace(p.ReadOnlyAssurance)) < 20 || len(p.ReadOnlyAssurance) > 4096 {
		return errors.New("macos_policy requires a native target, operation, argument/result keys, bounded input/calls and explicit read-only assurance")
	}
	selectors := []MacSelector{p.Input, p.Submit}
	if len(p.OutcomeFields) > 0 {
		if p.Outcome != (MacSelector{}) || len(p.OutcomeFields) > 16 || p.OutcomeFields[p.OutcomeArgument].Type != "text" {
			return errors.New("macOS outcome_fields requires 1..16 fields, a text argument echo, and no JSON outcome selector")
		}
		for key, f := range p.OutcomeFields {
			if !desktopFieldKey.MatchString(key) || (f.Type != "text" && f.Type != "integer") || f.Role != "AXStaticText" {
				return errors.New("macOS outcome fields require valid keys, static text selectors and text/integer types")
			}
			selectors = append(selectors, MacSelector{f.Name, f.Role})
		}
	} else {
		selectors = append(selectors, p.Outcome)
	}
	seen := map[string]bool{}
	for _, n := range selectors {
		key := n.Name + "\x00" + n.Role
		if strings.TrimSpace(n.Name) == "" || len(n.Name) > 512 || strings.TrimSpace(n.Role) == "" || len(n.Role) > 64 || !utf8.ValidString(n.Name+n.Role) || strings.ContainsRune(n.Name+n.Role, 0) || seen[key] {
			return errors.New("macOS policy requires distinct exact label/role selectors")
		}
		seen[key] = true
	}
	if !contains([]string{"AXTextField", "AXTextArea"}, p.Input.Role) || p.Submit.Role != "AXButton" {
		return errors.New("macOS operation requires a text input and button")
	}
	return nil
}
func authorizeMacWorkflow(a Account, env Environment, principal string, spec workflow.Spec) error {
	if env.DesktopPolicy != nil {
		return authorizeDesktop(a, env, principal, spec)
	}
	p := env.MacWorkflowPolicy
	if p == nil || validateMacPolicy(env) != nil || spec.Mode != "interactive" || spec.Transport != "cua" || !spec.ReadOnly || spec.RequiresAuth || a.ExpectedIdentity != "" || len(spec.AllowedOrigins) != 0 || len(spec.Operations) != 1 || spec.Operations[0] != p.Operation || spec.InteractivePolicySHA256 != interactivePolicyHash(env) {
		return errors.New("unsupported macOS interactive workflow or immutable policy binding")
	}
	if principal != "owner" && (!contains(a.Principals, principal) || !contains(a.InteractiveOperations[principal], p.Operation)) {
		return errors.New("macOS interactive operation not granted")
	}
	return nil
}
func macSelectedNode(tree cua.NativeSnapshot, selector MacSelector) (cua.NativeNode, error) {
	bad := errors.New("native selector is missing, ambiguous, truncated or outside the bound window")
	var selected cua.NativeNode
	count := 0
	if tree.ID == "" || tree.Truncated || !tree.ScreenshotValid || len(tree.Nodes) > 500 {
		return selected, bad
	}
	for _, n := range tree.Nodes {
		if n.Label == selector.Name && n.Role == selector.Role {
			selected = n
			count++
		}
	}
	b, f := tree.WindowBounds, selected.Frame
	for _, v := range []float64{b.X, b.Y, b.Width, b.Height, f.X, f.Y, f.W, f.H} {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return selected, bad
		}
	}
	if count != 1 || selected.Token == "" || b.Width <= 0 || b.Height <= 0 || f.W <= 0 || f.H <= 0 || f.X < b.X || f.Y < b.Y || f.X+f.W > b.X+b.Width || f.Y+f.H > b.Y+b.Height {
		return selected, bad
	}
	return selected, nil
}
func projectMacJSON(p MacWorkflowPolicy, tree cua.NativeSnapshot) (json.RawMessage, error) {
	if len(p.OutcomeFields) > 0 {
		return projectMacFields(p, tree)
	}
	node, err := macSelectedNode(tree, p.Outcome)
	if err != nil {
		return nil, err
	}
	value, ok := node.Value.(string)
	if !ok || len(value) > 64<<10 || !utf8.ValidString(value) {
		return nil, errors.New("native JSON outcome string unavailable")
	}
	var object map[string]json.RawMessage
	if json.Unmarshal([]byte(value), &object) != nil || object == nil {
		return nil, errors.New("native outcome must be a JSON object")
	}
	var argument *string
	if json.Unmarshal(object[p.OutcomeArgument], &argument) != nil || argument == nil {
		return nil, errors.New("native outcome lacks declared string argument echo")
	}
	return canonicalDBusJSON([]byte(value))
}
func macResultMatchesArgument(p MacWorkflowPolicy, result json.RawMessage, value string) bool {
	var object map[string]json.RawMessage
	var got *string
	return json.Unmarshal(result, &object) == nil && json.Unmarshal(object[p.OutcomeArgument], &got) == nil && got != nil && *got == value
}

// Fields come from the same fresh, bound AX snapshot. This does not infer that
// arbitrary labels form an atomic application transaction or a causal result.
func projectMacFields(p MacWorkflowPolicy, tree cua.NativeSnapshot) (json.RawMessage, error) {
	object := map[string]any{}
	if len(p.OutcomeFields) > 16 || p.Outcome != (MacSelector{}) || p.OutcomeFields[p.OutcomeArgument].Type != "text" {
		return nil, errors.New("invalid native field projection")
	}
	seen := map[string]bool{}
	for key, f := range p.OutcomeFields {
		selector := f.Name + "\x00" + f.Role
		if !desktopFieldKey.MatchString(key) || seen[selector] || f.Role != "AXStaticText" || (f.Type != "text" && f.Type != "integer") {
			return nil, errors.New("invalid native field selector or type")
		}
		seen[selector] = true
		node, err := macSelectedNode(tree, MacSelector{f.Name, f.Role})
		if err != nil {
			return nil, err
		}
		value, ok := node.Value.(string)
		if !ok || !utf8.ValidString(value) || len(value) > 4096 || strings.ContainsRune(value, 0) {
			return nil, errors.New("native outcome field requires a bounded UTF-8 string")
		}
		if f.Type == "integer" {
			n, err := strconv.ParseInt(value, 10, 64)
			if err != nil || strconv.FormatInt(n, 10) != value || n < -9007199254740991 || n > 9007199254740991 {
				return nil, errors.New("native outcome integer must be canonical and within exact JSON range")
			}
			object[key] = n
		} else {
			object[key] = value
		}
	}
	raw, err := json.Marshal(object)
	if err != nil || len(raw) > 64<<10 {
		return nil, errors.New("native projected outcome exceeds 64 KiB")
	}
	return raw, nil
}
