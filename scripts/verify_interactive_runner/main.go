// Internal interactive runtime verifier. Product routing remains deliberately
// unavailable until lifecycle, grants and promotion are integrated.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/interactive"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}
func main() {
	root, err := os.Getwd()
	must(err)
	var ready struct {
		URL       string                `json:"url"`
		State     string                `json:"state_directory"`
		Run       string                `json:"run_id"`
		Discovery []string              `json:"discovery_evidence"`
		Cases     []workflow.Validation `json:"cases"`
	}
	raw, err := os.ReadFile(filepath.Join(root, "work/interactive-ready.json"))
	must(err)
	must(json.Unmarshal(raw, &ready))
	token, err := os.ReadFile(filepath.Join(ready.State, "owner.token"))
	must(err)
	invoke := func(ctx context.Context, tool string, args map[string]any) (interactive.Observation, error) {
		data, _ := json.Marshal(map[string]any{"operation": "capture.action", "arguments": map[string]any{"account_id": "interactive", "run_id": ready.Run, "tool": tool, "arguments": args}})
		req, _ := http.NewRequestWithContext(ctx, "POST", ready.URL+"/v1/call", bytes.NewReader(data))
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
		req.Header.Set("Content-Type", "application/json")
		res, e := http.DefaultClient.Do(req)
		if e != nil {
			return interactive.Observation{}, e
		}
		defer res.Body.Close()
		if res.StatusCode != 200 {
			return interactive.Observation{}, fmt.Errorf("Cua action refused: %d", res.StatusCode)
		}
		var reply struct {
			Result struct {
				Result   json.RawMessage `json:"result"`
				Evidence string          `json:"evidence_ref"`
			} `json:"result"`
		}
		e = json.NewDecoder(io.LimitReader(res.Body, 3<<20)).Decode(&reply)
		return interactive.Observation{Result: reply.Result.Result, Evidence: reply.Result.Evidence}, e
	}
	policy := interactive.Policy{ReadOnlyAssurance: true, ReadPage: true, Pages: map[string]string{"catalog": "http://127.0.0.1:7320/"}, Controls: map[string]interactive.Control{"query": {Page: "catalog", Role: "textbox", Name: "Search products", Action: "type"}, "search": {Page: "catalog", Role: "button", Name: "Search", Action: "click"}}, MaxCalls: 32, MaxTextBytes: 200}
	source, err := os.ReadFile(filepath.Join(root, "examples/interactivecatalog/workflow.go"))
	must(err)
	m := workflow.Manager{Root: filepath.Join(ready.State, "interactive-workflows"), Go: filepath.Join(root, "work/tools/go/bin/go")}
	v, err := m.Create(workflow.Spec{Name: "interactive-catalog", AccountID: "interactive", Mode: "interactive", Transport: "cua", ReadOnly: true, TimeoutSeconds: 35, Operations: interactive.OperationIDs, Evidence: ready.Discovery, Source: string(source)})
	must(err)
	_, err = m.Build(context.Background(), v.ID)
	must(err)
	results := []workflow.Result{}
	for _, c := range ready.Cases {
		adapter, e := interactive.New(policy, invoke)
		must(e)
		ops, e := adapter.Operations(v.Spec.Operations)
		must(e)
		result, e := m.RunInteractive(context.Background(), v.ID, c.Input, true, ops)
		must(e)
		after, e := invoke(context.Background(), "get_browser_state", map[string]any{"snapshot_format": "semantic_v2"})
		must(e)
		var snap struct {
			Content []struct {
				Name string `json:"name"`
			} `json:"content_refs"`
		}
		must(json.Unmarshal(after.Result, &snap))
		canonical := func(raw json.RawMessage) string {
			var value any
			if json.Unmarshal(raw, &value) != nil {
				return ""
			}
			out, _ := json.Marshal(value)
			return string(out)
		}
		match := canonical(result.Output) == canonical(c.Expected)
		observed := false
		for _, node := range snap.Content {
			if canonical([]byte(node.Name)) == canonical(c.Expected) {
				observed = true
			}
		}
		if !match || !observed {
			panic("Go output failed independent fresh Cua outcome comparison")
		}
		c.Match = true
		c.Actual = result.Output
		c.At = time.Now().UTC()
		c.Interactive = result.Interactive
		c.InteractiveEvidence = adapter.Evidence()
		c.OutcomeEvidence = after.Evidence
		v, e = m.RecordValidation(v.ID, c)
		must(e)
		result.InteractiveEvidence = c.InteractiveEvidence
		results = append(results, result)
	}
	if !v.Validated {
		panic("fresh cases did not promote internal version")
	}
	adapter, err := interactive.New(policy, invoke)
	must(err)
	ops, err := adapter.Operations(v.Spec.Operations)
	must(err)
	routine, err := m.RunInteractive(context.Background(), v.ID, []byte(`{"query":"notebook"}`), false, ops)
	must(err)
	routine.InteractiveEvidence = adapter.Evidence()
	report := map[string]any{"status": "passed", "internal_runtime_only": true, "version": v, "validation_results": results, "routine_result": routine, "policy": policy, "missing_product_integration": []string{"API creation/promotion and account UI grants", "job-owned Cua lifecycle and schedules", "same-session takeover, authentication and recovery"}}
	data, err := json.MarshalIndent(report, "", "  ")
	must(err)
	must(os.WriteFile(filepath.Join(root, "outputs/interactive-runtime-execution.json"), append(data, '\n'), 0600))
	fmt.Println(`{"status":"passed","report":"outputs/interactive-runtime-execution.json"}`)
}
