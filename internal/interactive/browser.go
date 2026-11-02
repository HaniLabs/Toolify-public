// Package interactive admits fixed Cua actions for a trusted host's declared
// page/control policy. Cua supplies every observation and interaction.
package interactive

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"strings"
	"sync"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/jsonvalue"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/nativebroker"
)

var OperationIDs = []string{"browser.navigate", "browser.snapshot", "browser.type", "browser.click"}

// CompositeOperationIDs are separate so legacy fixed-page and hybrid grants
// cannot silently acquire the new observation capability.
var CompositeOperationIDs = []string{"browser.navigate", "browser.json_snapshot"}

type Control struct {
	InputRoute string `json:"input_route,omitempty"`
	Page       string `json:"page"`
	Role       string `json:"role"`
	Name       string `json:"name"`
	Action     string `json:"action"`
}
type Policy struct {
	TextOutcome   *TextOutcome         `json:"text_outcome,omitempty"`
	CompositePage *CompositePagePolicy `json:"composite_page,omitempty"`
	// This is the owner's assertion about the selected app controls, not a
	// technical guarantee about a web application's effects.
	ReadOnlyAssurance bool               `json:"read_only_assurance"`
	ReadPage          bool               `json:"read_page"`
	Pages             map[string]string  `json:"pages"`
	Controls          map[string]Control `json:"controls"`
	MaxCalls          int                `json:"max_calls"`
	MaxTextBytes      int                `json:"max_text_bytes"`
}

// CompositePagePolicy permits one coordinator-bound query page, never a
// workflow-supplied URL. Projection and assertions are interpreted by the
// trusted host; defining this policy alone grants no execution authority.
type CompositePagePolicy struct {
	Page       string                 `json:"page"`
	Query      CompositeQueryTemplate `json:"query"`
	Projection JSONOutcome            `json:"projection"`
	Assertions []CompositeAssertion   `json:"assertions"`
}

type CompositeAssertion struct {
	Field       string  `json:"field"`
	InputField  string  `json:"input_field,omitempty"`
	Constant    *string `json:"constant,omitempty"`
	ArrayLength *int    `json:"array_length,omitempty"`
}

// Validate checks policy without creating or invoking any runtime authority.
func Validate(policy Policy) error { _, err := normalize(policy); return err }
func (p *Policy) UnmarshalJSON(raw []byte) error {
	type plain Policy
	var v plain
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&v); err != nil {
		return err
	}
	*p = Policy(v)
	return nil
}

type Observation struct {
	Result   json.RawMessage
	Evidence string
}
type Invoke func(context.Context, string, map[string]any) (Observation, error)
type Browser struct {
	mu           sync.Mutex
	policy       Policy
	invoke       Invoke
	boundInput   json.RawMessage
	boundOrigins []string
	boundURL     string
	calls        int
	refs         []string
}

func canonical(raw string) (string, error) {
	u, e := url.Parse(raw)
	if e != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" || len(raw) > 2048 {
		return "", errors.New("interactive page must be an explicit HTTP(S) URL without credentials, query or fragment")
	}
	if u.Path == "" {
		u.Path = "/"
	}
	return u.String(), nil
}
func normalize(policy Policy) (Policy, error) {
	if !policy.ReadOnlyAssurance || !policy.ReadPage || policy.MaxCalls < 1 || policy.MaxCalls > 64 || policy.MaxTextBytes < 1 || policy.MaxTextBytes > 4096 || len(policy.Pages) > 8 || len(policy.Controls) > 16 {
		return Policy{}, errors.New("explicit bounded read-only page authority required")
	}
	if policy.CompositePage != nil {
		if len(policy.Pages) != 0 || len(policy.Controls) != 0 || policy.TextOutcome != nil {
			return Policy{}, errors.New("composite page must be an independent read-only policy")
		}
		p := policy.CompositePage
		if !nativebroker.ValidID(p.Page) || ValidateJSONOutcome(p.Projection) != nil || len(p.Assertions) < 1 || len(p.Assertions) > 32 {
			return Policy{}, errors.New("invalid composite page projection")
		}
		seen, covered := map[string]bool{}, map[string]bool{}
		for _, a := range p.Assertions {
			_, projected := p.Projection.Fields[a.Field]
			_, input := p.Query.Fields[a.InputField]
			sources := 0
			if a.InputField != "" {
				sources++
			}
			if a.Constant != nil {
				sources++
			}
			if a.ArrayLength != nil {
				sources++
			}
			if !projected || seen[a.Field] || sources != 1 || a.InputField != "" && !input || a.Constant != nil && len(*a.Constant) > 256 || a.ArrayLength != nil && (*a.ArrayLength < 0 || *a.ArrayLength > 100) {
				return Policy{}, errors.New("invalid composite input assertion")
			}
			seen[a.Field] = true
			if a.InputField != "" {
				covered[a.InputField] = true
			}
		}
		if len(covered) != len(p.Query.Fields) {
			return Policy{}, errors.New("every composite input must be asserted")
		}
		// Validate the template with bounded synthetic inputs. Real execution is
		// bound separately to the admitted input and configured origins.
		endpoint, err := url.Parse(p.Query.Endpoint)
		if err != nil {
			return Policy{}, errors.New("invalid composite endpoint")
		}
		example := map[string]string{}
		for key, field := range p.Query.Fields {
			if field.MinDigits < 1 || field.MinDigits > 20 {
				return Policy{}, errors.New("invalid composite field bounds")
			}
			example[key] = "1" + strings.Repeat("0", field.MinDigits-1)
		}
		raw, err := json.Marshal(example)
		if err != nil {
			return Policy{}, errors.New("invalid composite example")
		}
		if _, err = BindCompositeQuery(p.Query, raw, []string{endpoint.Scheme + "://" + endpoint.Host}); err != nil {
			return Policy{}, err
		}
		copy := *p
		copy.Query.Object = append(json.RawMessage(nil), p.Query.Object...)
		copy.Query.Fields = map[string]CompositeField{}
		for key, field := range p.Query.Fields {
			copy.Query.Fields[key] = field
		}
		copy.Query.Slots = make([]CompositeSlot, len(p.Query.Slots))
		for i, slot := range p.Query.Slots {
			copy.Query.Slots[i] = CompositeSlot{Path: append([]string(nil), slot.Path...), Field: slot.Field}
		}
		copy.Projection.Fields = map[string]JSONField{}
		for key, field := range p.Projection.Fields {
			copy.Projection.Fields[key] = JSONField{Path: append([]string{}, field.Path...)}
		}
		copy.Assertions = make([]CompositeAssertion, len(p.Assertions))
		for i, a := range p.Assertions {
			copy.Assertions[i] = a
			if a.Constant != nil {
				v := *a.Constant
				copy.Assertions[i].Constant = &v
			}
			if a.ArrayLength != nil {
				v := *a.ArrayLength
				copy.Assertions[i].ArrayLength = &v
			}
		}
		policy.CompositePage = &copy
		policy.Pages = map[string]string{}
		policy.Controls = map[string]Control{}
		return policy, nil
	}
	if len(policy.Pages) < 1 {
		return Policy{}, errors.New("explicit bounded read-only page authority required")
	}
	// Copy policy maps; the coordinator cannot change authority underneath a run.
	pages := map[string]string{}
	controls := map[string]Control{}
	for id, raw := range policy.Pages {
		if !nativebroker.ValidID(id) {
			return Policy{}, errors.New("invalid page id")
		}
		u, e := canonical(raw)
		if e != nil {
			return Policy{}, e
		}
		pages[id] = u
	}
	for id, c := range policy.Controls {
		if c.InputRoute != "" && (c.Action != "click" || (c.InputRoute != "trusted" && c.InputRoute != "dom_event")) {
			return Policy{}, errors.New("click input_route must explicitly select trusted or dom_event")
		}
		if !nativebroker.ValidID(id) || pages[c.Page] == "" || c.Name == "" || len(c.Name) > 200 || (c.Action != "type" && c.Action != "click") || (c.Action == "type" && c.Role != "textbox") || (c.Action == "click" && c.Role != "button") {
			return Policy{}, errors.New("invalid bounded control authority")
		}
		controls[id] = c
	}
	if policy.TextOutcome != nil {
		if err := validateTextOutcome(*policy.TextOutcome); err != nil {
			return Policy{}, err
		}
		if pages[policy.TextOutcome.Page] == "" {
			return Policy{}, errors.New("text outcome page is outside policy")
		}
		copy := *policy.TextOutcome
		copy.Fields = map[string]TextField{}
		for key, field := range policy.TextOutcome.Fields {
			copy.Fields[key] = field
		}
		policy.TextOutcome = &copy
	}
	policy.Pages = pages
	policy.Controls = controls
	return policy, nil
}
func New(policy Policy, invoke Invoke) (*Browser, error) {
	if invoke == nil {
		return nil, errors.New("Cua invocation authority required")
	}
	normalized, err := normalize(policy)
	if err != nil {
		return nil, err
	}
	if normalized.CompositePage != nil {
		return nil, errors.New("composite policy requires admitted input binding")
	}
	return &Browser{policy: normalized, invoke: invoke}, nil
}

// NewBoundComposite admits one exact coordinator-constructed page for this
// input. The callback must itself protect and project the DOM result; no raw
// URL, query, assertion or input is supplied by the saved workflow.
func NewBoundComposite(policy Policy, input json.RawMessage, origins []string, invoke Invoke) (*Browser, error) {
	if invoke == nil {
		return nil, errors.New("Cua invocation authority required")
	}
	normalized, err := normalize(policy)
	if err != nil || normalized.CompositePage == nil {
		return nil, errors.New("valid composite policy required")
	}
	bound, err := BindCompositeQuery(normalized.CompositePage.Query, input, origins)
	if err != nil {
		return nil, err
	}
	return &Browser{policy: normalized, invoke: invoke, boundInput: append(json.RawMessage(nil), input...), boundOrigins: append([]string(nil), origins...), boundURL: bound.URL}, nil
}
func (b *Browser) Evidence() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string{}, b.refs...)
}
func (b *Browser) call(ctx context.Context, tool string, args map[string]any) (Observation, error) {
	if err := ctx.Err(); err != nil {
		return Observation{}, err
	}
	if b.calls >= b.policy.MaxCalls {
		return Observation{}, errors.New("interactive Cua call budget exhausted")
	}
	b.calls++
	result, err := b.invoke(ctx, tool, args)
	if result.Evidence != "" {
		b.refs = append(b.refs, result.Evidence)
	}
	if err != nil {
		return Observation{}, err
	}
	if ctx.Err() != nil {
		return Observation{}, ctx.Err()
	}
	if result.Evidence == "" || len(result.Result) > 2<<20 || !json.Valid(result.Result) {
		return Observation{}, errors.New("bounded Cua result with evidence required")
	}
	return result, nil
}

type node struct {
	Ref        string   `json:"ref"`
	Role       string   `json:"role"`
	Name       *string  `json:"name"`
	Frame      string   `json:"frame"`
	Visibility string   `json:"visibility"`
	Actions    []string `json:"actions"`
}
type snapshot struct {
	Page struct {
		URL string `json:"url"`
	} `json:"page"`
	Refs    []node `json:"refs"`
	Content []node `json:"content_refs"`
}

func (b *Browser) observe(ctx context.Context) (snapshot, error) {
	o, e := b.call(ctx, "get_browser_state", map[string]any{"snapshot_format": "semantic_v2"})
	if e != nil {
		return snapshot{}, e
	}
	var s snapshot
	if json.Unmarshal(o.Result, &s) != nil || len(s.Refs) > 2048 || len(s.Content) > 2048 {
		return s, errors.New("Cua snapshot outside contract")
	}
	if b.policy.CompositePage != nil {
		if !MatchesCompositeQuery(b.policy.CompositePage.Query, b.boundInput, b.boundOrigins, s.Page.URL) {
			return s, errors.New("page outside input-bound composite authority")
		}
		return s, nil
	}
	u, e := canonical(s.Page.URL)
	if e != nil {
		return s, errors.New("page outside interactive authority")
	}
	allowed := false
	for _, page := range b.policy.Pages {
		allowed = allowed || page == u
	}
	if !allowed {
		return s, errors.New("page outside interactive authority")
	}
	s.Page.URL = u
	return s, nil
}
func decode(raw json.RawMessage, out any) error {
	if len(raw) > 8192 || len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return errors.New("bounded argument object required")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if e := d.Decode(out); e != nil {
		return errors.New("invalid interactive arguments")
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("trailing interactive arguments")
	}
	return nil
}
func (b *Browser) Operations(ids []string) ([]nativebroker.Operation, error) {
	if len(ids) < 1 || len(ids) > 5 {
		return nil, errors.New("interactive operations required")
	}
	if b.policy.CompositePage != nil && (len(ids) != 2 || !has(ids, "browser.navigate") || !has(ids, "browser.json_snapshot")) {
		return nil, errors.New("composite policy requires only navigation and JSON observation")
	}
	seen := map[string]bool{}
	out := []nativebroker.Operation{}
	for _, id := range ids {
		if seen[id] || b.policy.CompositePage == nil && !has(OperationIDs, id) || b.policy.CompositePage != nil && !has(CompositeOperationIDs, id) {
			return nil, errors.New("unknown or duplicate interactive operation")
		}
		seen[id] = true
		out = append(out, nativebroker.Operation{ID: id, ReadOnly: true, MaxCalls: 32, Handle: func(ctx context.Context, raw json.RawMessage) (json.RawMessage, error) {
			b.mu.Lock()
			defer b.mu.Unlock()
			return b.handle(ctx, id, raw)
		}})
	}
	return out, nil
}
func has(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}
func (b *Browser) handle(ctx context.Context, id string, raw json.RawMessage) (json.RawMessage, error) {
	if b.policy.CompositePage != nil {
		if _, err := jsonvalue.Decode(raw); err != nil {
			return nil, errors.New("invalid or ambiguous interactive arguments")
		}
	}
	switch id {
	case "browser.navigate":
		var args struct {
			Page string `json:"page"`
		}
		if e := decode(raw, &args); e != nil {
			return nil, e
		}
		page := b.policy.Pages[args.Page]
		if b.policy.CompositePage != nil && args.Page == b.policy.CompositePage.Page {
			page = b.boundURL
		}
		if page == "" {
			return nil, errors.New("page not granted")
		}
		if _, e := b.call(ctx, "browser_navigate", map[string]any{"url": page}); e != nil {
			return nil, e
		}
		s, e := b.observe(ctx)
		if e != nil {
			return nil, e
		}
		if b.policy.CompositePage == nil && s.Page.URL != page {
			return nil, errors.New("navigation redirected away from declared page")
		}
		return json.Marshal(map[string]any{"page": args.Page})
	case "browser.json_snapshot":
		if b.policy.CompositePage == nil {
			return nil, errors.New("composite JSON observation is not granted")
		}
		var args struct{}
		if e := decode(raw, &args); e != nil {
			return nil, e
		}
		if _, e := b.observe(ctx); e != nil {
			return nil, e
		}
		result, e := b.call(ctx, "browser_json_snapshot", map[string]any{})
		if e != nil {
			return nil, e
		}
		if len(result.Result) > 64<<10 {
			return nil, errors.New("projected JSON exceeds budget")
		}
		value, e := jsonvalue.Decode(result.Result)
		object, ok := value.(map[string]any)
		if e != nil || !ok || len(object) != len(b.policy.CompositePage.Projection.Fields) {
			return nil, errors.New("host must return the exact projected JSON object")
		}
		for key := range b.policy.CompositePage.Projection.Fields {
			if _, exists := object[key]; !exists {
				return nil, errors.New("host returned an incomplete JSON projection")
			}
		}
		admitted, err := jsonvalue.Decode(b.boundInput)
		inputs, ok := admitted.(map[string]any)
		if err != nil || !ok {
			return nil, errors.New("composite input binding unavailable")
		}
		for _, assertion := range b.policy.CompositePage.Assertions {
			if assertion.ArrayLength != nil {
				actual, ok := object[assertion.Field].([]any)
				if !ok || len(actual) != *assertion.ArrayLength {
					return nil, errors.New("projected array length assertion does not match")
				}
				continue
			}
			actual, ok := object[assertion.Field].(string)
			if !ok {
				return nil, errors.New("projected identity assertion must be text")
			}
			if assertion.Constant != nil {
				if actual != *assertion.Constant {
					return nil, errors.New("projected constant assertion does not match")
				}
			} else if actual != inputs[assertion.InputField] {
				return nil, errors.New("projected input assertion does not match")
			}
		}
		if _, e := b.observe(ctx); e != nil {
			return nil, e
		}
		return result.Result, nil
	case "browser.snapshot":
		var args struct{}
		if e := decode(raw, &args); e != nil {
			return nil, e
		}
		s, e := b.observe(ctx)
		if e != nil {
			return nil, e
		}
		content := []string{}
		size := 0
		for _, n := range s.Content {
			if n.Frame == "main" && n.Visibility == "in_viewport" && n.Name != nil {
				size += len(*n.Name)
				if size > 64<<10 {
					return nil, errors.New("visible page content exceeds budget")
				}
				content = append(content, *n.Name)
			}
		}
		return json.Marshal(map[string]any{"url": s.Page.URL, "content": content})
	case "browser.type", "browser.click":
		var args struct {
			Control string  `json:"control"`
			Text    *string `json:"text,omitempty"`
		}
		if e := decode(raw, &args); e != nil {
			return nil, e
		}
		c, ok := b.policy.Controls[args.Control]
		action := strings.TrimPrefix(id, "browser.")
		if !ok || c.Action != action {
			return nil, errors.New("control not granted for action")
		}
		if action == "type" && (args.Text == nil || len(*args.Text) > b.policy.MaxTextBytes) || action == "click" && args.Text != nil {
			return nil, errors.New("invalid control text")
		}
		s, e := b.observe(ctx)
		if e != nil {
			return nil, e
		}
		if s.Page.URL != b.policy.Pages[c.Page] {
			return nil, errors.New("control page mismatch")
		}
		ref := ""
		matches := 0
		for _, n := range s.Refs {
			if n.Frame == "main" && n.Visibility == "in_viewport" && n.Role == c.Role && n.Name != nil && *n.Name == c.Name && has(n.Actions, action) {
				ref = n.Ref
				matches++
			}
		}
		if matches != 1 || ref == "" {
			return nil, errors.New("declared control is absent or ambiguous")
		}
		params := map[string]any{"ref": ref}
		if action == "click" && c.InputRoute != "" {
			params["input_route"] = c.InputRoute
		}
		if action == "type" {
			params["text"] = *args.Text
			params["replace"] = true
		}
		if _, e = b.call(ctx, "browser_"+action, params); e != nil {
			return nil, e
		}
		return json.Marshal(map[string]any{"control": args.Control, "performed": action})
	}
	return nil, errors.New("interactive operation unavailable")
}
