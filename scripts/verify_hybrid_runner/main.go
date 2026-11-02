// Internal hybrid runtime verification. Product authority stays unavailable.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/broker"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/hybrid"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/interactive"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/service"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

func must(e error) {
	if e != nil {
		panic(e)
	}
}
func main() {
	root, e := os.Getwd()
	must(e)
	state := filepath.Join(root, "work", "hybrid-runtime-"+evidence.ID())
	s, e := service.New(state, filepath.Join(root, "work/tools/go/bin/go"), filepath.Join(root, "work/venv/bin/cua-driver"))
	must(e)
	defer s.Close()
	ctx := context.Background()
	call := func(op string, args map[string]any) (any, error) { return s.Call(ctx, "owner", op, args) }
	_, e = call("environment.put", map[string]any{"id": "env", "kind": "browser", "origins": []string{"http://127.0.0.1:7323"}})
	must(e)
	_, e = call("account.put", map[string]any{"id": "hybrid", "environment_id": "env", "expected_identity": "fixture-alice", "identity_url": "http://127.0.0.1:7323/api/whoami", "sign_in_url": "http://127.0.0.1:7323/hybrid"})
	must(e)
	run := ""
	start := func() {
		v, err := call("capture.start", map[string]any{"account_id": "hybrid"})
		must(err)
		run = v.(map[string]any)["run_id"].(string)
	}
	action := func(c context.Context, tool string, args map[string]any) (interactive.Observation, error) {
		v, err := s.Call(c, "owner", "capture.action", map[string]any{"account_id": "hybrid", "run_id": run, "tool": tool, "arguments": args})
		if err != nil {
			return interactive.Observation{}, err
		}
		r := v.(map[string]any)
		raw, err := json.Marshal(r["result"])
		return interactive.Observation{Result: raw, Evidence: r["evidence_ref"].(string)}, err
	}
	snapshot := func() interactive.Observation {
		v, err := action(ctx, "get_browser_state", map[string]any{"snapshot_format": "semantic_v2"})
		must(err)
		return v
	}
	ref := func(role, name string) string {
		snap := snapshot()
		var page struct {
			Refs []struct{ Ref, Role, Name string }
		}
		must(json.Unmarshal(snap.Result, &page))
		found := ""
		for _, r := range page.Refs {
			if r.Role == role && r.Name == name {
				if found != "" {
					panic("ambiguous control")
				}
				found = r.Ref
			}
		}
		if found == "" {
			panic("control missing")
		}
		return found
	}
	click := func(name string) {
		_, err := action(ctx, "browser_click", map[string]any{"ref": ref("button", name)})
		must(err)
	}
	navigate := func() {
		_, err := action(ctx, "browser_navigate", map[string]any{"url": "http://127.0.0.1:7323/hybrid"})
		must(err)
	}
	credentials := func(c context.Context) (string, string, error) {
		_, err := s.Call(c, "owner", "auth.handoff", map[string]any{"account_id": "hybrid", "run_id": run})
		if err != nil {
			return "", "", err
		}
		raw, err := os.ReadFile(filepath.Join(state, "state.json"))
		if err != nil {
			return "", "", err
		}
		var saved service.State
		if err = json.Unmarshal(raw, &saved); err != nil {
			return "", "", err
		}
		session := saved.Sessions["hybrid"]
		raw, err = s.Evidence.Raw("hybrid", session.RunID, session.Artifact)
		if err != nil {
			return "", "", err
		}
		var material service.SessionMaterial
		if err = json.Unmarshal(raw, &material); err != nil {
			return "", "", err
		}
		if material.Identity != "fixture-alice" {
			return "", "", fmt.Errorf("wrong identity")
		}
		return material.Cookie, material.Origin, nil
	}
	search := func(q string) workflow.Validation {
		_, err := action(ctx, "browser_type", map[string]any{"ref": ref("textbox", "Search products"), "text": q, "replace": true})
		must(err)
		click("Search")
		for i := 0; i < 20; i++ {
			snap := snapshot()
			var page struct {
				Content []struct{ Name, Frame, Visibility string } `json:"content_refs"`
			}
			must(json.Unmarshal(snap.Result, &page))
			for _, n := range page.Content {
				var result struct {
					Query string `json:"query"`
					Stock *int   `json:"total_stock"`
				}
				if n.Frame == "main" && n.Visibility == "in_viewport" && json.Unmarshal([]byte(n.Name), &result) == nil && result.Query == q && result.Stock != nil {
					input, _ := json.Marshal(map[string]string{"query": q})
					return workflow.Validation{Input: input, Expected: []byte(n.Name), OutcomeEvidence: snap.Evidence}
				}
			}
			time.Sleep(100 * time.Millisecond)
		}
		panic("visible result unavailable")
	}
	stop := func() {
		_, err := call("capture.stop", map[string]any{"account_id": "hybrid", "run_id": run})
		must(err)
		v, err := call("capture.get", map[string]any{"account_id": "hybrid", "run_id": run})
		must(err)
		r := v.(service.CaptureRecord)
		if r.State != "completed" || r.CleanupError != "" {
			panic("capture cleanup unverified")
		}
	}
	fmt.Println("Discovering real UI preparation and its HTTP outcome")
	start()
	navigate()
	click("Sign in as fixture-alice")
	_, _, e = credentials(ctx)
	must(e)
	discovery := search("blue")
	stop()
	start()
	navigate()
	click("Sign in as fixture-alice")
	_, _, e = credentials(ctx)
	must(e)
	cases := []workflow.Validation{search("green"), search("absent")}
	policy := interactive.Policy{ReadOnlyAssurance: true, ReadPage: true, Pages: map[string]string{"catalog": "http://127.0.0.1:7323/hybrid"}, Controls: map[string]interactive.Control{"query": {Page: "catalog", Role: "textbox", Name: "Search products", Action: "type"}, "search": {Page: "catalog", Role: "button", Name: "Search", Action: "click"}}, MaxCalls: 32, MaxTextBytes: 200}
	rule := broker.Rule{ID: "catalog.lookup", URL: "http://127.0.0.1:7323/private/prepared-catalog", Method: "GET", Network: "loopback", ReadOnly: true, Auth: true, Query: map[string]broker.Parameter{"q": {Required: true, MaxBytes: 200}}, MaxCalls: 2, MaxResponseBytes: 65536}
	record := func(a broker.Audit) (string, error) {
		ev, err := s.Evidence.Append(evidence.Event{RunID: run, AccountID: "hybrid", EnvironmentID: "env", Kind: "hybrid.http", Clock: evidence.Clock{Source: "host-wall", Normalized: time.Now().UTC(), Basis: "same coordinator host"}, Data: map[string]any{"audit": a, "relationship": "host-issued fixed HTTP read; UI prerequisite verified separately"}}, nil)
		return run + "/" + ev.ID, err
	}
	create := func() *hybrid.Runtime {
		r, err := hybrid.New(policy, []broker.Rule{rule}, action, credentials, record)
		must(err)
		return r
	}
	ids := append(append([]string{}, interactive.OperationIDs...), "catalog.lookup")
	source, e := os.ReadFile(filepath.Join(root, "examples/hybridcatalog/workflow.go"))
	must(e)
	manager := workflow.Manager{Root: filepath.Join(state, "hybrid-workflows"), Go: filepath.Join(root, "work/tools/go/bin/go")}
	v, e := manager.Create(workflow.Spec{Name: "hybrid-catalog", AccountID: "hybrid", Mode: "hybrid", Transport: "hybrid", ReadOnly: true, RequiresAuth: true, TimeoutSeconds: 35, Operations: ids, Evidence: []string{discovery.OutcomeEvidence}, Source: string(source)})
	must(e)
	_, e = manager.Build(ctx, v.ID)
	must(e)
	canonical := func(raw []byte) string {
		var x any
		if json.Unmarshal(raw, &x) != nil {
			return ""
		}
		b, _ := json.Marshal(x)
		return string(b)
	}
	observeMatch := func(want []byte) string {
		snap := snapshot()
		var page struct {
			Page    struct{ URL string }
			Content []struct{ Name, Frame, Visibility string } `json:"content_refs"`
		}
		must(json.Unmarshal(snap.Result, &page))
		matches := 0
		for _, n := range page.Content {
			if n.Frame == "main" && n.Visibility == "in_viewport" && canonical([]byte(n.Name)) == canonical(want) {
				matches++
			}
		}
		if page.Page.URL != policy.Pages["catalog"] || matches != 1 {
			panic("independent visible outcome mismatch")
		}
		return snap.Evidence
	}
	results := []workflow.Result{}
	for _, c := range cases {
		adapter := create()
		ops, err := adapter.Operations(ids)
		must(err)
		result, err := manager.RunHybrid(ctx, v.ID, c.Input, true, ops)
		must(err)
		if canonical(result.Output) != canonical(c.Expected) {
			panic("HTTP result disagrees with independent UI expectation")
		}
		c.OutcomeEvidence = observeMatch(c.Expected)
		c.Actual = result.Output
		c.Match = true
		c.At = time.Now().UTC()
		c.Hybrid = result.Hybrid
		c.Broker = ptr(adapter.HTTPReport())
		c.HybridEvidence = append(adapter.Evidence(), c.OutcomeEvidence)
		v, err = manager.RecordValidation(v.ID, c)
		must(err)
		result.HybridEvidence = c.HybridEvidence
		result.Broker = c.Broker
		results = append(results, result)
	}
	if !v.Validated {
		panic("changed cases did not promote internal workflow")
	}
	fmt.Println("Checking HTTP prerequisite refusal, then routine mixed execution")
	probe := create()
	ops, e := probe.Operations(ids)
	must(e)
	_, e = ops[len(ops)-1].Handle(ctx, []byte(`{"query":{"q":"notebook"}}`))
	if e == nil {
		panic("HTTP endpoint did not require Cua preparation")
	}
	probeReport := probe.HTTPReport()
	if len(probeReport.Events) != 1 || probeReport.Events[0].Status != 409 {
		panic("unprepared read was not explicitly refused")
	}
	adapter := create()
	ops, e = adapter.Operations(ids)
	must(e)
	routine, e := manager.RunHybrid(ctx, v.ID, []byte(`{"query":"notebook"}`), false, ops)
	must(e)
	after := observeMatch(routine.Output)
	routine.HybridEvidence = append(adapter.Evidence(), after)
	routine.Broker = ptr(adapter.HTTPReport())
	// The identity callback re-reads the browser after server-side expiry; an old
	// saved handoff must not silently authorize another HTTP call.
	click("Expire fixture session")
	expired := false
	for i := 0; i < 20; i++ {
		_, _, err := credentials(ctx)
		if err != nil && strings.Contains(err.Error(), "needs-sign-in") {
			expired = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !expired {
		panic("fixture expiry not observed")
	}
	expiredAdapter := create()
	ops, e = expiredAdapter.Operations(ids)
	must(e)
	_, e = ops[len(ops)-1].Handle(ctx, []byte(`{"query":{"q":"notebook"}}`))
	if e == nil || !expiredAdapter.HTTPReport().NeedsSignIn {
		panic("stale credentials reused")
	}
	stop()
	report := map[string]any{"status": "passed", "internal_runtime_only": true, "state_directory": state, "version": v, "validation": results, "routine": routine, "unprepared_http": probeReport, "unprepared_evidence": probe.Evidence(), "expired_credentials_rejected": true, "runtime_capture": run, "missing_product_integration": []string{"combined account grants and policy binding", "job and validation capture ownership", "product promotion, schedules and same-session recovery"}}
	raw, e := json.MarshalIndent(report, "", "  ")
	must(e)
	must(os.WriteFile(filepath.Join(root, "outputs/hybrid-runtime-checks.json"), append(raw, '\n'), 0600))
	fmt.Println(`{"status":"passed","report":"outputs/hybrid-runtime-checks.json"}`)
}
func ptr(r broker.Report) *broker.Report { return &r }
