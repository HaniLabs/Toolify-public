package service

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

func TestTypedJobScheduleAndValidationAdmission(t *testing.T) {
	s, _ := accountFixture(t)
	schema := json.RawMessage(`{"type":"object","properties":{"q":{"type":"string"}},"required":["q"],"additionalProperties":false}`)
	v, err := s.Workflows.Create(workflow.Spec{Name: "typed", AccountID: "a", Mode: "http", ReadOnly: true, InputSchema: schema, OutputSchema: schema, TimeoutSeconds: 3, AllowedOrigins: []string{"http://127.0.0.1:7320"}, Evidence: []string{"run/event"}, Source: "package main\nfunc main(){}"})
	if err != nil {
		t.Fatal(err)
	}
	// Synthetic persisted validation state lets admission run; no execution proof.
	v.Validated = true
	raw, _ := json.Marshal(v)
	if err = os.WriteFile(filepath.Join(s.Workflows.Root, v.ID, "version.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	calls := []struct {
		op   string
		args map[string]any
	}{
		{"workflow.run", map[string]any{"account_id": "a", "version_id": v.ID, "input": map[string]any{"q": 3}}},
		{"schedule.create", map[string]any{"account_id": "a", "version_id": v.ID, "input": map[string]any{"q": 3}, "next": time.Now().Add(time.Hour)}},
		{"workflow.validate", map[string]any{"account_id": "a", "version_id": v.ID, "cases": []any{map[string]any{"input": map[string]any{"q": 3}}}}},
	}
	for _, call := range calls {
		_, err = s.Call(context.Background(), "owner", call.op, call.args)
		if err == nil || !strings.Contains(err.Error(), "input contract") {
			t.Fatal(call.op, err)
		}
	}
	if len(s.state.Jobs) != 0 || len(s.state.Schedules) != 0 {
		t.Fatal("invalid contract persisted job or schedule")
	}
	v.Spec.ReadOnly = false
	v.Spec.Transport = "broker"
	v.Spec.Operations = []string{"fixture.write"}
	raw, _ = json.Marshal(v)
	if err = os.WriteFile(filepath.Join(s.Workflows.Root, v.ID, "version.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	a := s.state.Accounts["a"]
	env := s.state.Environments[a.EnvironmentID]
	if _, err = s.prepareWrites(a, env, "owner", v.ID, []json.RawMessage{[]byte(`{"q":3}`)}, nil); err == nil || !strings.Contains(err.Error(), "input contract") {
		t.Fatal("invalid write reached plan", err)
	}
	if len(s.state.Jobs) != 0 {
		t.Fatal("invalid write approval persisted")
	}
}
