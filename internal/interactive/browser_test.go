package interactive

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func policyFixture() Policy {
	return Policy{ReadOnlyAssurance: true, ReadPage: true, Pages: map[string]string{"catalog": "http://127.0.0.1:7320/"}, Controls: map[string]Control{"query": {Page: "catalog", Role: "textbox", Name: "Search products", Action: "type"}, "search": {Page: "catalog", Role: "button", Name: "Search", Action: "click"}}, MaxCalls: 10, MaxTextBytes: 100}
}

const pageSnapshot = `{"page":{"url":"http://127.0.0.1:7320/"},"refs":[{"ref":"fresh:1","role":"textbox","name":"Search products","frame":"main","visibility":"in_viewport","actions":["type"]},{"ref":"fresh:2","role":"button","name":"Search","frame":"main","visibility":"in_viewport","actions":["click"]}],"content_refs":[{"name":"Visible result","frame":"main","visibility":"in_viewport"},{"name":"offscreen secret","frame":"main","visibility":"offscreen"}]}`

func TestControlAuthorityUsesFreshCuaRefs(t *testing.T) {
	var calls []string
	b, err := New(policyFixture(), func(_ context.Context, tool string, args map[string]any) (Observation, error) {
		calls = append(calls, tool)
		if tool == "browser_type" && args["ref"] != "fresh:1" {
			t.Fatal("unguarded ref", args)
		}
		raw := json.RawMessage(`{}`)
		if tool == "get_browser_state" {
			raw = []byte(pageSnapshot)
		}
		return Observation{Result: raw, Evidence: "run/event"}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	ops, _ := b.Operations(OperationIDs)
	if _, err = ops[2].Handle(context.Background(), []byte(`{"control":"query","text":"blue"}`)); err != nil {
		t.Fatal(err)
	}
	if strings.Join(calls, ",") != "get_browser_state,browser_type" {
		t.Fatal("action lacked immediate snapshot", calls)
	}
	before := len(calls)
	for _, raw := range []string{`{"control":"query","text":"x","ref":"forged"}`, `{"control":"query","text":"x","pid":123}`, `{"control":"missing","text":"x"}`, `null`, `{} {}`} {
		if _, err = ops[2].Handle(context.Background(), []byte(raw)); err == nil {
			t.Fatal("bad authority admitted", raw)
		}
	}
	if len(calls) != before {
		t.Fatal("invalid request reached Cua")
	}
	result, err := ops[1].Handle(context.Background(), []byte(`{}`))
	if err != nil || strings.Contains(string(result), "offscreen secret") {
		t.Fatal(string(result), err)
	}
}
func TestAmbiguousForeignAndHiddenControlsRefuse(t *testing.T) {
	for _, snapshot := range []string{
		strings.Replace(pageSnapshot, "7320/", "7321/", 1),
		strings.Replace(pageSnapshot, `"refs":[`, `"refs":[{"ref":"duplicate","role":"textbox","name":"Search products","frame":"main","visibility":"in_viewport","actions":["type"]},`, 1),
		strings.Replace(pageSnapshot, `"visibility":"in_viewport"`, `"visibility":"offscreen"`, 1),
	} {
		mutations := 0
		b, _ := New(policyFixture(), func(_ context.Context, tool string, _ map[string]any) (Observation, error) {
			if tool != "get_browser_state" {
				mutations++
			}
			return Observation{Result: []byte(snapshot), Evidence: "run/event"}, nil
		})
		ops, _ := b.Operations([]string{"browser.type"})
		if _, err := ops[0].Handle(context.Background(), []byte(`{"control":"query","text":"x"}`)); err == nil || mutations != 0 {
			t.Fatal("unsafe control invoked", err, mutations)
		}
	}
}
func TestBudgetCancellationAndPolicyCopy(t *testing.T) {
	p := policyFixture()
	p.MaxCalls = 1
	b, _ := New(p, func(_ context.Context, _ string, _ map[string]any) (Observation, error) {
		return Observation{Result: []byte(pageSnapshot), Evidence: "run/event"}, nil
	})
	p.Pages["catalog"] = "http://untrusted.example/"
	ops, _ := b.Operations([]string{"browser.snapshot"})
	if _, err := ops[0].Handle(context.Background(), []byte(`{}`)); err != nil {
		t.Fatal("policy changed underneath run", err)
	}
	if _, err := ops[0].Handle(context.Background(), []byte(`{}`)); err == nil {
		t.Fatal("budget ignored")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ops[0].Handle(ctx, []byte(`{}`)); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestClickDeliveryRouteIsOwnerBoundWithoutFallback(t *testing.T) {
	for _, route := range []string{"", "trusted", "dom_event"} {
		t.Run("route-"+route, func(t *testing.T) {
			p := policyFixture()
			control := p.Controls["search"]
			control.InputRoute = route
			p.Controls["search"] = control
			clicks := 0
			refusal := errors.New("Cua refused requested input")
			b, err := New(p, func(_ context.Context, tool string, args map[string]any) (Observation, error) {
				if tool == "get_browser_state" {
					return Observation{Result: []byte(pageSnapshot), Evidence: "run/snapshot"}, nil
				}
				clicks++
				if args["ref"] != "fresh:2" || (route == "" && args["input_route"] != nil) || (route != "" && args["input_route"] != route) {
					t.Fatal("delivery authority changed", args)
				}
				return Observation{}, refusal
			})
			if err != nil {
				t.Fatal(err)
			}
			// External mutation cannot silently select a different delivery route.
			control.InputRoute = "dom_event"
			p.Controls["search"] = control
			ops, _ := b.Operations([]string{"browser.click"})
			if _, err = ops[0].Handle(context.Background(), []byte(`{"control":"search","input_route":"dom_event"}`)); err == nil || clicks != 0 {
				t.Fatal("workflow changed owner route", err)
			}
			if _, err = ops[0].Handle(context.Background(), []byte(`{"control":"search"}`)); !errors.Is(err, refusal) || clicks != 1 {
				t.Fatal("refusal retried or swallowed", err, clicks)
			}
		})
	}
	for _, control := range []Control{{Page: "catalog", Role: "textbox", Name: "Search products", Action: "type", InputRoute: "dom_event"}, {Page: "catalog", Role: "button", Name: "Search", Action: "click", InputRoute: "foreground"}} {
		p := policyFixture()
		p.Controls["bad"] = control
		if Validate(p) == nil {
			t.Fatal("invalid route accepted")
		}
	}
}
