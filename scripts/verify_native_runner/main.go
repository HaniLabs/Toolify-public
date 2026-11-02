// Controlled integration verifier for the internal application-API runtime.
// It is deliberately separate from product workflow promotion and job routing.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/nativebroker"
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
		VersionID string                `json:"version_id"`
		URL       string                `json:"url"`
		State     string                `json:"state_directory"`
		Run       string                `json:"run_id"`
		Discovery string                `json:"discovery_evidence"`
		Cases     []workflow.Validation `json:"cases"`
	}
	raw, err := os.ReadFile(filepath.Join(root, "work/native-runtime-ready.json"))
	must(err)
	must(json.Unmarshal(raw, &ready))
	token, err := os.ReadFile(filepath.Join(ready.State, "owner.token"))
	must(err)
	api := func(ctx context.Context, operation string, args map[string]any, out any) error {
		data, _ := json.Marshal(map[string]any{"operation": operation, "arguments": args})
		request, _ := http.NewRequestWithContext(ctx, "POST", ready.URL+"/v1/call", bytes.NewReader(data))
		request.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
		request.Header.Set("Content-Type", "application/json")
		response, e := http.DefaultClient.Do(request)
		if e != nil {
			return e
		}
		defer response.Body.Close()
		if response.StatusCode != 200 {
			return fmt.Errorf("private API %s failed: %d", operation, response.StatusCode)
		}
		var envelope struct {
			Result json.RawMessage `json:"result"`
		}
		if e = json.NewDecoder(io.LimitReader(response.Body, 2<<20)).Decode(&envelope); e != nil {
			return e
		}
		return json.Unmarshal(envelope.Result, out)
	}
	nativeRefs := []string{}
	operation := nativebroker.Operation{ID: "android.battery.read", ReadOnly: true, MaxCalls: 1, Handle: func(ctx context.Context, args json.RawMessage) (json.RawMessage, error) {
		var params map[string]json.RawMessage
		if json.Unmarshal(args, &params) != nil || params == nil || len(params) != 0 {
			return nil, errors.New("battery read accepts an empty object")
		}
		var action struct {
			Artifacts []string `json:"artifacts"`
			Evidence  string   `json:"evidence_ref"`
		}
		if e := api(ctx, "capture.action", map[string]any{"account_id": "native", "run_id": ready.Run, "tool": "android_battery", "arguments": map[string]any{}}, &action); e != nil {
			return nil, e
		}
		if len(action.Artifacts) != 1 {
			return nil, errors.New("native artifact missing")
		}
		var artifact struct {
			Text string `json:"text"`
			MIME string `json:"mime_type"`
		}
		if e := api(ctx, "evidence.artifact", map[string]any{"account_id": "native", "event_ref": action.Artifacts[0]}, &artifact); e != nil {
			return nil, e
		}
		if artifact.MIME != "application/json" {
			return nil, errors.New("native artifact type mismatch")
		}
		var reading struct {
			Level  int `json:"level"`
			Scale  int `json:"scale"`
			Status int `json:"status"`
		}
		if json.Unmarshal([]byte(artifact.Text), &reading) != nil || reading.Scale != 100 || reading.Level < 0 || reading.Level > 100 || reading.Status < 1 || reading.Status > 5 {
			return nil, errors.New("native reading unavailable")
		}
		nativeRefs = append(nativeRefs, action.Evidence)
		return json.Marshal(reading)
	}}
	source, err := os.ReadFile(filepath.Join(root, "examples/androidbattery/workflow.go"))
	must(err)
	manager := workflow.Manager{Root: filepath.Join(ready.State, "native-workflows"), Go: filepath.Join(root, "work/tools/go/bin/go")}
	var version workflow.Version
	if ready.VersionID == "" {
		version, err = manager.Create(workflow.Spec{Name: "android-battery", AccountID: "native", Mode: "application-api", Transport: "native", ReadOnly: true, TimeoutSeconds: 15, Operations: []string{operation.ID}, Evidence: []string{ready.Discovery}, Description: "Read percent or full-charge state through the fixed Android battery service diagnostic.", Source: string(source)})
		must(err)
		_, err = manager.Build(context.Background(), version.ID)
		must(err)

	} else {
		version, err = manager.Get(ready.VersionID)
		must(err)
	}
	for i, c := range ready.Cases {
		result, e := manager.RunApplication(context.Background(), version.ID, c.Input, true, []nativebroker.Operation{operation})
		must(e)
		var want, got any
		must(json.Unmarshal(c.Expected, &want))
		must(json.Unmarshal(result.Output, &got))
		a, _ := json.Marshal(want)
		b, _ := json.Marshal(got)
		if !bytes.Equal(a, b) {
			panic("native Go result differs from independently observed UI")
		}
		c.Actual = result.Output
		c.Match = true
		c.Native = result.Native
		c.At = time.Now().UTC()
		ready.Cases[i] = c
		_, err = manager.RecordValidation(version.ID, c)
		must(err)
	}
	finalVersion, err := manager.Get(version.ID)
	must(err)
	var final *workflow.Result
	if finalVersion.Validated {
		result, e := manager.RunApplication(context.Background(), version.ID, json.RawMessage(`{"field":"percent"}`), false, []nativebroker.Operation{operation})
		must(e)
		final = &result
	}
	var previous struct {
		Version string   `json:"version_id"`
		Refs    []string `json:"native_operation_evidence"`
	}
	if data, e := os.ReadFile(filepath.Join(root, "outputs/native-runtime-execution.json")); e == nil && len(data) < 1<<20 && json.Unmarshal(data, &previous) == nil && previous.Version == version.ID {
		nativeRefs = append(previous.Refs, nativeRefs...)
	}
	report := map[string]any{"status": "passed", "version_id": version.ID, "discovery_evidence": ready.Discovery, "fresh_validation_run": ready.Run, "cases": finalVersion.Validation, "routine_execution": final, "native_operation_evidence": nativeRefs, "scope": "internal runner with real Cua Android callback; private verifier-owned version store", "product_api_promotion": false, "product_job_routing": false}
	raw, err = json.MarshalIndent(report, "", "  ")
	must(err)
	must(os.WriteFile(filepath.Join(root, "outputs/native-runtime-execution.json"), raw, 0600))
	fmt.Println("Native Go validation matched independent Cua observation; promoted:", finalVersion.Validated)
}
