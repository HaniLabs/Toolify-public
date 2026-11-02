package service

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/nativebroker"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

type AndroidSelector struct {
	Class       string `json:"class"`
	ResourceID  string `json:"resource_id,omitempty"`
	Description string `json:"content_description,omitempty"`
	Text        string `json:"text,omitempty"`
}
type AndroidWorkflowPolicy struct {
	Operation         string          `json:"operation"`
	Argument          string          `json:"argument"`
	Reset             AndroidSelector `json:"reset"`
	Input             AndroidSelector `json:"input"`
	Submit            AndroidSelector `json:"submit"`
	Outcome           AndroidSelector `json:"outcome"`
	OutcomeArgument   string          `json:"outcome_argument"`
	MaxInputBytes     int             `json:"max_input_bytes"`
	MaxCalls          int             `json:"max_calls"`
	ReadOnlyAssurance string          `json:"read_only_assurance"`
}
type androidWorkflowView struct {
	ID, Serial, Boot, Package string
	Width, Height             int
	Nodes                     []map[string]string
}

func validateAndroidWorkflowPolicy(env Environment) error {
	p := env.AndroidWorkflowPolicy
	if p == nil {
		return nil
	}
	if !isAndroidKind(env.Kind) || env.AndroidPackage == "" || len(env.NativeOperations) != 0 || !nativebroker.ValidID(p.Operation) || !desktopFieldKey.MatchString(p.Argument) || !desktopFieldKey.MatchString(p.OutcomeArgument) || p.MaxInputBytes < 1 || p.MaxInputBytes > 1024 || p.MaxCalls < 1 || p.MaxCalls > 4 || len(strings.TrimSpace(p.ReadOnlyAssurance)) < 20 || len(p.ReadOnlyAssurance) > 4096 {
		return errors.New("android_policy requires an Android app, one interactive operation, bounded input/calls and explicit read-only reset/submit assurance; native operations must be omitted")
	}
	seen := map[AndroidSelector]bool{}
	for _, n := range []AndroidSelector{p.Reset, p.Input, p.Submit, p.Outcome} {
		if n.Class == "" || len(n.Class) > 128 || n.ResourceID == "" && n.Description == "" && n.Text == "" || seen[n] {
			return errors.New("Android policy requires distinct exact class and label/resource selectors")
		}
		for _, v := range []string{n.Class, n.ResourceID, n.Description, n.Text} {
			if len(v) > 512 || strings.ContainsRune(v, 0) {
				return errors.New("Android policy selector exceeds bounds")
			}
		}
		seen[n] = true
	}
	if p.Input.Class != "android.widget.EditText" || p.Input.Text != "" || p.Reset.Class != "android.widget.Button" || p.Submit.Class != "android.widget.Button" || p.Outcome.Class != "android.widget.TextView" || p.Outcome.Text != "" {
		return errors.New("Android policy requires a text field, reset/submit buttons and variable JSON text result")
	}
	return nil
}
func authorizeAndroidWorkflow(a Account, env Environment, principal string, spec workflow.Spec) error {
	p := env.AndroidWorkflowPolicy
	if p == nil || validateAndroidWorkflowPolicy(env) != nil || spec.Mode != "interactive" || spec.Transport != "cua" || !spec.ReadOnly || spec.RequiresAuth || a.ExpectedIdentity != "" || len(spec.AllowedOrigins) != 0 || len(spec.Operations) != 1 || spec.Operations[0] != p.Operation || spec.InteractivePolicySHA256 != interactivePolicyHash(env) {
		return errors.New("unsupported Android interactive workflow or immutable policy binding")
	}
	if principal != "owner" && (!contains(a.Principals, principal) || !contains(a.InteractiveOperations[principal], p.Operation)) {
		return errors.New("Android interactive operation not granted")
	}
	return nil
}
func parseAndroidWorkflowView(raw []byte, view androidWorkflowView) (androidWorkflowView, error) {
	bad := errors.New("bounded protected Android workflow XML required")
	if len(raw) > 2<<20 || view.ID == "" || view.Width < 1 || view.Height < 1 || view.Width > 10000 || view.Height > 10000 {
		return view, bad
	}
	d := xml.NewDecoder(bytes.NewReader(raw))
	depth, roots := 0, 0
	for {
		t, e := d.Token()
		if e == io.EOF {
			break
		}
		if e != nil {
			return view, bad
		}
		switch n := t.(type) {
		case xml.StartElement:
			depth++
			if depth > 128 {
				return view, bad
			}
			if depth == 1 {
				roots++
				if roots != 1 || n.Name.Local != "hierarchy" {
					return view, bad
				}
			}
			if n.Name.Local == "node" {
				if len(view.Nodes) >= 10000 {
					return view, bad
				}
				attrs := map[string]string{}
				for _, a := range n.Attr {
					if _, ok := attrs[a.Name.Local]; ok || a.Name.Space != "" {
						return view, bad
					}
					attrs[a.Name.Local] = a.Value
				}
				view.Nodes = append(view.Nodes, attrs)
			}
		case xml.EndElement:
			depth--
		}
	}
	if roots != 1 || depth != 0 {
		return view, bad
	}
	return view, nil
}
func androidSelectedNode(view androidWorkflowView, want AndroidSelector) (map[string]string, error) {
	bad := errors.New("Android selector is missing, ambiguous, disabled, protected or outside the observed screen")
	var selected map[string]string
	count := 0
	for _, n := range view.Nodes {
		if n["package"] != view.Package || n["class"] != want.Class {
			continue
		}
		if want.ResourceID != "" && n["resource-id"] != want.ResourceID || want.Description != "" && n["content-desc"] != want.Description || want.Text != "" && n["text"] != want.Text {
			continue
		}
		selected = n
		count++
	}
	if count != 1 || selected["workflow-ref"] == "" || selected["enabled"] != "true" || selected["password"] != "false" {
		return nil, bad
	}
	var x1, y1, x2, y2 int
	bounds := selected["bounds"]
	if n, e := fmt.Sscanf(bounds, "[%d,%d][%d,%d]", &x1, &y1, &x2, &y2); e != nil || n != 4 || fmt.Sprintf("[%d,%d][%d,%d]", x1, y1, x2, y2) != bounds || x1 < 0 || y1 < 0 || x1 >= x2 || y1 >= y2 || x2 > view.Width || y2 > view.Height {
		return nil, bad
	}
	return selected, nil
}
func projectAndroidWorkflowJSON(p AndroidWorkflowPolicy, view androidWorkflowView) (json.RawMessage, error) {
	n, e := androidSelectedNode(view, p.Outcome)
	if e != nil {
		return nil, e
	}
	if len(n["text"]) > 64<<10 {
		return nil, errors.New("Android JSON result exceeds 64 KiB")
	}
	result, e := canonicalDBusJSON([]byte(n["text"]))
	if e != nil {
		return nil, e
	}
	var object map[string]json.RawMessage
	var echo *string
	if json.Unmarshal(result, &object) != nil || object == nil || json.Unmarshal(object[p.OutcomeArgument], &echo) != nil || echo == nil {
		return nil, errors.New("Android result requires a JSON object with the declared string argument echo")
	}
	return result, nil
}
func androidWorkflowArgument(p AndroidWorkflowPolicy, raw json.RawMessage) (string, error) {
	var values map[string]json.RawMessage
	var value *string
	if len(raw) > 16384 || json.Unmarshal(raw, &values) != nil || len(values) != 1 || json.Unmarshal(values[p.Argument], &value) != nil || value == nil || len(*value) > p.MaxInputBytes {
		return "", errors.New("Android operation requires its one declared bounded string argument")
	}
	if *value != "" {
		if _, e := validateAndroidArguments("android_type", map[string]any{"snapshot_id": "observed", "ref": "observed", "text": *value}); e != nil {
			return "", e
		}
	}
	return *value, nil
}
func androidWorkflowEcho(p AndroidWorkflowPolicy, result json.RawMessage, value string) bool {
	var object map[string]json.RawMessage
	var got *string
	return json.Unmarshal(result, &object) == nil && json.Unmarshal(object[p.OutcomeArgument], &got) == nil && got != nil && *got == value
}

func androidWorkflowPendingResult(p AndroidWorkflowPolicy, view androidWorkflowView, value string) error {
	if _, err := androidSelectedNode(view, p.Outcome); err != nil {
		return err
	}
	result, err := projectAndroidWorkflowJSON(p, view)
	if err == nil && androidWorkflowEcho(p, result, value) {
		return errors.New("Android result already matches before submission; fresh outcome cannot be established")
	}
	return nil
}

func androidWorkflowControls(p AndroidWorkflowPolicy, view androidWorkflowView) error {
	seen := map[string]bool{}
	for _, selector := range []AndroidSelector{p.Reset, p.Input, p.Submit, p.Outcome} {
		n, err := androidSelectedNode(view, selector)
		if err != nil {
			return err
		}
		if seen[n["workflow-ref"]] {
			return errors.New("Android operation selectors resolve to the same control")
		}
		seen[n["workflow-ref"]] = true
		if selector != p.Outcome && n["clickable"] != "true" {
			return errors.New("Android operation control is not clickable")
		}
	}
	return nil
}
