package interactive

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func compositePolicyFixture() Policy {
	condition := "NEW"
	return Policy{
		ReadOnlyAssurance: true, ReadPage: true, MaxCalls: 10, MaxTextBytes: 100,
		CompositePage: &CompositePagePolicy{
			Page: "result", Query: fulfillmentTemplate(),
			Projection: JSONOutcome{Fields: map[string]JSONField{
				"sku": {Path: []string{"sku"}}, "zip": {Path: []string{"zip"}},
				"store": {Path: []string{"store"}}, "condition": {Path: []string{"condition"}},
			}},
			Assertions: []CompositeAssertion{
				{Field: "sku", InputField: "sku"}, {Field: "zip", InputField: "zip"},
				{Field: "store", InputField: "store"}, {Field: "condition", Constant: &condition},
			},
		},
	}
}

func TestCompositeBrowserInputBindingAndOperationScope(t *testing.T) {
	p := compositePolicyFixture()
	input := json.RawMessage(`{"sku":"6458411","zip":"02108","store":"7"}`)
	origins := []string{"https://www.bestbuy.com"}
	bound, err := BindCompositeQuery(p.CompositePage.Query, input, origins)
	if err != nil {
		t.Fatal(err)
	}
	var calls []string
	var navigated string
	invoke := func(_ context.Context, tool string, args map[string]any) (Observation, error) {
		calls = append(calls, tool)
		var raw json.RawMessage
		switch tool {
		case "browser_navigate":
			if len(args) != 1 || args["url"] != bound.URL {
				t.Fatalf("navigation not bound to admitted input: %#v", args)
			}
			navigated = args["url"].(string)
			raw = []byte(`{}`)
		case "get_browser_state":
			raw, _ = json.Marshal(map[string]any{"page": map[string]string{"url": navigated}})
		case "browser_json_snapshot":
			if len(args) != 0 {
				t.Fatalf("saved workflow supplied authority: %#v", args)
			}
			raw = []byte(`{"sku":"6458411","zip":"02108","store":"7","condition":"NEW"}`)
		default:
			t.Fatal("unexpected host operation", tool)
		}
		return Observation{Result: raw, Evidence: "run/event"}, nil
	}
	if _, err = New(p, invoke); err == nil {
		t.Fatal("unbound constructor admitted composite authority")
	}
	b, err := NewBoundComposite(p, input, origins, invoke)
	if err != nil {
		t.Fatal(err)
	}
	// Mutating the caller's structures must not change admitted authority.
	input[8] = '9'
	origins[0] = "https://evil.test"
	p.CompositePage.Query.Fields["sku"] = CompositeField{MinDigits: 1, MaxDigits: 1}
	p.CompositePage.Query.Slots[0].Path[0] = "evil"
	*p.CompositePage.Assertions[3].Constant = "USED"
	if _, err = b.Operations([]string{"browser.navigate", "browser.click"}); err == nil {
		t.Fatal("composite policy admitted a control operation")
	}
	ops, err := b.Operations(CompositeOperationIDs)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{`{"page":"result","url":"https://evil.test"}`, `{"page":"result","sku":"1"}`, `{"page":"other"}`, `{"page":"other","page":"result"}`, `null`} {
		if _, err := ops[0].Handle(context.Background(), []byte(bad)); err == nil {
			t.Fatalf("accepted workflow-controlled navigation %s", bad)
		}
	}
	if len(calls) != 0 {
		t.Fatal("rejected navigation reached host", calls)
	}
	if _, err = ops[0].Handle(context.Background(), []byte(`{"page":"result"}`)); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{`{"sku":"1"}`, `{"url":"https://evil.test"}`, `null`} {
		if _, err := ops[1].Handle(context.Background(), []byte(bad)); err == nil {
			t.Fatalf("accepted workflow-controlled snapshot %s", bad)
		}
	}
	result, err := ops[1].Handle(context.Background(), []byte(`{}`))
	if err != nil || string(result) != `{"sku":"6458411","zip":"02108","store":"7","condition":"NEW"}` {
		t.Fatal(string(result), err)
	}
	if strings.Join(calls, ",") != "browser_navigate,get_browser_state,get_browser_state,browser_json_snapshot,get_browser_state" {
		t.Fatal("missing pre/post page checks", calls)
	}
	if len(b.Evidence()) != len(calls) {
		t.Fatal("missing host evidence references")
	}
	fixed, err := New(policyFixture(), invoke)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = fixed.Operations([]string{"browser.json_snapshot"}); err == nil {
		t.Fatal("legacy fixed policy gained composite operation")
	}
}

func TestCompositeBrowserRejectsSpoofedObservations(t *testing.T) {
	p := compositePolicyFixture()
	input := json.RawMessage(`{"sku":"6458411","zip":"02108","store":"7"}`)
	origins := []string{"https://www.bestbuy.com"}
	bound, _ := BindCompositeQuery(p.CompositePage.Query, input, origins)
	for _, tc := range []struct {
		name, observed, payload string
		missingEvidence         bool
	}{
		{"wrong SKU", strings.Replace(bound.URL, "6458411", "6458412", 1), `{"sku":"6458411","zip":"02108","store":"7","condition":"NEW"}`, false},
		{"extra query", bound.URL + "&extra=1", `{"sku":"6458411","zip":"02108","store":"7","condition":"NEW"}`, false},
		{"wrong host", strings.Replace(bound.URL, "www.bestbuy.com", "evil.test", 1), `{"sku":"6458411","zip":"02108","store":"7","condition":"NEW"}`, false},
		{"duplicate projected key", bound.URL, `{"sku":"6458411","sku":"2","zip":"02108","store":"7","condition":"NEW"}`, false},
		{"incomplete projection", bound.URL, `{"sku":"6458411"}`, false},
		{"extra projected field", bound.URL, `{"sku":"6458411","zip":"02108","store":"7","condition":"NEW","extra":1}`, false},
		{"wrong projected SKU", bound.URL, `{"sku":"2","zip":"02108","store":"7","condition":"NEW"}`, false},
		{"wrong projected ZIP", bound.URL, `{"sku":"6458411","zip":"02109","store":"7","condition":"NEW"}`, false},
		{"wrong projected store", bound.URL, `{"sku":"6458411","zip":"02108","store":"8","condition":"NEW"}`, false},
		{"wrong projected condition", bound.URL, `{"sku":"6458411","zip":"02108","store":"7","condition":"USED"}`, false},
		{"wrong projected type", bound.URL, `{"sku":6458411,"zip":"02108","store":"7","condition":"NEW"}`, false},
		{"missing evidence", bound.URL, `{"sku":"6458411","zip":"02108","store":"7","condition":"NEW"}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, err := NewBoundComposite(p, input, origins, func(_ context.Context, tool string, _ map[string]any) (Observation, error) {
				if tool == "get_browser_state" {
					raw, _ := json.Marshal(map[string]any{"page": map[string]string{"url": tc.observed}})
					return Observation{Result: raw, Evidence: "run/state"}, nil
				}
				evidence := "run/projection"
				if tc.missingEvidence {
					evidence = ""
				}
				return Observation{Result: []byte(tc.payload), Evidence: evidence}, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			ops, _ := b.Operations(CompositeOperationIDs)
			if _, err := ops[1].Handle(context.Background(), []byte(`{}`)); err == nil {
				t.Fatal("unsafe observation accepted")
			}
		})
	}
}

func TestCompositePolicyRequiresAllBoundAssertions(t *testing.T) {
	for _, edit := range []func(*Policy){
		func(p *Policy) { p.Pages = map[string]string{"other": "https://www.bestbuy.com/"} },
		func(p *Policy) {
			p.Controls = map[string]Control{"click": {Page: "result", Role: "button", Action: "click", Name: "Buy"}}
		},
		func(p *Policy) { p.CompositePage.Assertions = p.CompositePage.Assertions[1:] },
		func(p *Policy) { p.CompositePage.Assertions[0].Field = "other" },
		func(p *Policy) { p.CompositePage.Assertions[0].InputField = "other" },
		func(p *Policy) {
			p.CompositePage.Assertions = append(p.CompositePage.Assertions, p.CompositePage.Assertions[0])
		},
		func(p *Policy) { p.CompositePage.Assertions[0].Constant = p.CompositePage.Assertions[3].Constant },
	} {
		p := compositePolicyFixture()
		edit(&p)
		if err := Validate(p); err == nil {
			t.Fatal("accepted invalid composite policy", fmt.Sprintf("%+v", p))
		}
	}
	p := compositePolicyFixture()
	_, err := NewBoundComposite(p, []byte(`{"sku":"6458411","zip":"02108","store":"7"}`), []string{"https://evil.test"}, func(context.Context, string, map[string]any) (Observation, error) {
		return Observation{}, errors.New("unexpected")
	})
	if err == nil {
		t.Fatal("accepted undeclared origin")
	}
}

func TestCompositeObservationRefusesPostCaptureNavigation(t *testing.T) {
	p := compositePolicyFixture()
	input := json.RawMessage(`{"sku":"6458411","zip":"02108","store":"7"}`)
	origins := []string{"https://www.bestbuy.com"}
	bound, _ := BindCompositeQuery(p.CompositePage.Query, input, origins)
	states := 0
	b, err := NewBoundComposite(p, input, origins, func(_ context.Context, tool string, _ map[string]any) (Observation, error) {
		if tool == "get_browser_state" {
			states++
			page := bound.URL
			if states == 2 {
				page = strings.Replace(page, "6458411", "6458412", 1)
			}
			raw, _ := json.Marshal(map[string]any{"page": map[string]string{"url": page}})
			return Observation{Result: raw, Evidence: "run/state"}, nil
		}
		return Observation{Result: []byte(`{"sku":"6458411","zip":"02108","store":"7","condition":"NEW"}`), Evidence: "run/projection"}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	ops, _ := b.Operations(CompositeOperationIDs)
	if _, err := ops[1].Handle(context.Background(), []byte(`{}`)); err == nil || states != 2 {
		t.Fatal("navigation after observation was not refused", err, states)
	}
}

func TestCompositeArrayLengthAssertions(t *testing.T) {
	p := compositePolicyFixture()
	length := 1
	p.CompositePage.Projection.Fields["options"] = JSONField{Path: []string{"options"}}
	p.CompositePage.Assertions = append(p.CompositePage.Assertions, CompositeAssertion{Field: "options", ArrayLength: &length})
	if err := Validate(p); err != nil {
		t.Fatal(err)
	}
	input := json.RawMessage(`{"sku":"6458411","zip":"02108","store":"7"}`)
	origins := []string{"https://www.bestbuy.com"}
	bound, _ := BindCompositeQuery(p.CompositePage.Query, input, origins)
	for _, tc := range []struct {
		name, options string
		want          bool
	}{
		{"exact", `[{"state":"available"}]`, true},
		{"empty", `[]`, false},
		{"multiple", `[1,2]`, false},
		{"non-array", `1`, false},
		{"null", `null`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, err := NewBoundComposite(p, input, origins, func(_ context.Context, tool string, _ map[string]any) (Observation, error) {
				if tool == "get_browser_state" {
					raw, _ := json.Marshal(map[string]any{"page": map[string]string{"url": bound.URL}})
					return Observation{Result: raw, Evidence: "run/state"}, nil
				}
				return Observation{Result: []byte(`{"sku":"6458411","zip":"02108","store":"7","condition":"NEW","options":` + tc.options + `}`), Evidence: "run/projection"}, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			ops, _ := b.Operations(CompositeOperationIDs)
			_, err = ops[1].Handle(context.Background(), []byte(`{}`))
			if (err == nil) != tc.want {
				t.Fatalf("success = %v, want %v; %v", err == nil, tc.want, err)
			}
		})
	}
	for _, invalid := range []int{-1, 101} {
		length = invalid
		if Validate(p) == nil {
			t.Fatalf("accepted array length %d", invalid)
		}
	}
	length = 0
	if Validate(p) != nil {
		t.Fatal("zero-length array assertion should be valid")
	}
	length = 1
	p.CompositePage.Assertions[len(p.CompositePage.Assertions)-1].InputField = "sku"
	if Validate(p) == nil {
		t.Fatal("accepted both array and input assertion")
	}
}
