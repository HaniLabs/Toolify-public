package service

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/spaces"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

const desktopReadOperation = "desktop.read"

// DesktopPolicy grants only named accessibility value reads. It grants no
// control actions, arbitrary selectors, shell, network or application API.
type DesktopPolicy struct {
	Fields   []DesktopField `json:"fields"`
	MaxCalls int            `json:"max_calls"`
}
type DesktopField struct {
	Match     string `json:"match,omitempty"`
	Attribute string `json:"attribute,omitempty"`
	Key       string `json:"key"`
	Name      string `json:"name"`
	Role      string `json:"role"`
}

var desktopFieldKey = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

func validateDesktopPolicy(env Environment) error {
	p := env.DesktopPolicy
	if p == nil {
		return nil
	}
	mac := env.Kind == "macos-native" && env.MacOS != nil
	if (!mac && (env.Kind != "linux-space" || env.Space == nil)) || len(p.Fields) < 1 || len(p.Fields) > 16 || p.MaxCalls < 1 || p.MaxCalls > 16 {
		return errors.New("desktop_policy requires a Linux Space or macOS target, 1..16 fields and max_calls 1..16")
	}
	if mac && (env.MacWorkflowPolicy != nil || env.AppleEventPolicy != nil) {
		return errors.New("macOS desktop reads cannot mix with input/button or Apple Event policies")
	}
	keys, selectors := map[string]bool{}, map[string]bool{}
	for _, f := range p.Fields {
		selector := f.Match + "\x00" + f.Name + "\x00" + f.Role
		if !desktopFieldKey.MatchString(f.Key) || keys[f.Key] || selectors[selector] || (strings.TrimSpace(f.Name) == "" && !(mac && f.Match == "unique-role" && f.Name == "")) || len(f.Name) > 512 || !utf8.ValidString(f.Name+f.Role) || strings.ContainsRune(f.Name, 0) || strings.TrimSpace(f.Role) == "" || len(f.Role) > 64 || strings.ContainsRune(f.Role, 0) {
			return errors.New("desktop fields need distinct keys and exact bounded name/role selectors")
		}
		if !mac && (f.Match != "" || f.Attribute != "") {
			return errors.New("Linux desktop reads support only exact name/role value selectors")
		}
		if mac && ((!contains([]string{"", "unique-role"}, f.Match)) || (f.Match == "unique-role" && f.Name != "") || !contains([]string{"", "value", "label"}, f.Attribute) || !contains([]string{"AXTextArea", "AXTextField", "AXStaticText", "AXWindow"}, f.Role) || (f.Role == "AXWindow" && f.Attribute != "label")) {
			return errors.New("macOS desktop fields require an admitted text/window role, exact or unique-role match, and value/label attribute")
		}
		keys[f.Key], selectors[selector] = true, true
	}
	return nil
}
func authorizeDesktop(a Account, env Environment, principal string, spec workflow.Spec) error {
	if env.DesktopPolicy == nil || validateDesktopPolicy(env) != nil || spec.Mode != "interactive" || spec.Transport != "cua" || !spec.ReadOnly || spec.RequiresAuth || a.ExpectedIdentity != "" || len(spec.AllowedOrigins) != 0 || len(spec.Operations) != 1 || spec.Operations[0] != desktopReadOperation || spec.InteractivePolicySHA256 != interactivePolicyHash(env) {
		return errors.New("unsupported desktop interactive read contract or policy binding")
	}
	if principal != "owner" && (!contains(a.Principals, principal) || !contains(a.InteractiveOperations[principal], desktopReadOperation)) {
		return errors.New("desktop.read operation not granted")
	}
	return nil
}
func desktopReadFields(raw []byte) ([]string, error) {
	var request struct {
		Fields []string `json:"fields"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var extra any
	if len(raw) > 4096 || dec.Decode(&request) != nil || dec.Decode(&extra) != io.EOF || len(request.Fields) == 0 || len(request.Fields) > 16 {
		return nil, errors.New("desktop.read requires 1..16 configured field keys")
	}
	return request.Fields, nil
}
func projectDesktop(p DesktopPolicy, tree spaces.Snapshot, fields []string) (json.RawMessage, error) {
	bad := errors.New("desktop projection unavailable: missing, ambiguous, unbounded or invalid field")
	if tree.ID == "" || tree.Truncated || len(tree.Nodes) > 2048 || len(fields) == 0 || len(fields) > 16 {
		return nil, bad
	}
	ids := map[string]bool{}
	for _, n := range tree.Nodes {
		if n.ID == "" || ids[n.ID] || len(n.Name) > 4096 || len(n.Value) > 4096 {
			return nil, bad
		}
		ids[n.ID] = true
	}
	out := map[string]string{}
	for _, key := range fields {
		if _, ok := out[key]; ok {
			return nil, bad
		}
		var field *DesktopField
		for i := range p.Fields {
			if p.Fields[i].Key == key {
				field = &p.Fields[i]
			}
		}
		if field == nil {
			return nil, bad
		}
		matches := 0
		value := ""
		for _, n := range tree.Nodes {
			if n.Name != field.Name || n.Role != field.Role {
				continue
			}
			// Ambiguity is refused even if one duplicate has invalid/off-screen bounds.
			matches++
			if len(n.Bounds) != 4 || n.Bounds[2] <= 0 || n.Bounds[3] <= 0 {
				return nil, bad
			}
			for _, v := range n.Bounds {
				if math.IsNaN(v) || math.IsInf(v, 0) {
					return nil, bad
				}
			}
			value = n.Value
		}
		if matches != 1 {
			return nil, bad
		}
		out[key] = value
	}
	raw, err := json.Marshal(out)
	if err != nil || len(raw) > 64<<10 {
		return nil, bad
	}
	return raw, nil
}
func desktopExpectedFields(raw []byte) ([]string, error) {
	var expected map[string]string
	if len(raw) > 64<<10 || json.Unmarshal(raw, &expected) != nil || len(expected) == 0 || len(expected) > 16 {
		return nil, errors.New("desktop outcome requires a nonempty object of configured string fields")
	}
	fields := make([]string, 0, len(expected))
	for k := range expected {
		fields = append(fields, k)
	}
	return fields, nil
}
