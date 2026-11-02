package service

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/broker"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

func TestHTTPGrantsCannotBeBypassedByDirectJobsOrSchedules(t *testing.T) {
	s, _ := accountFixture(t)
	ctx := context.Background()
	rule := broker.Rule{ID: "lookup", URL: "http://127.0.0.1:7320/catalog", Method: "GET", Network: "loopback", ReadOnly: true, MaxCalls: 1, MaxResponseBytes: 1024}
	_, err := s.Call(ctx, "owner", "environment.put", map[string]any{"id": "rules-env", "kind": "browser", "origins": []string{"http://127.0.0.1:7320"}, "http_rules": []broker.Rule{rule}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.Call(ctx, "owner", "account.put", map[string]any{"id": "rules-account", "environment_id": "rules-env", "principals": []string{"agent"}, "grants": map[string][]string{"agent": {"workflow.run", "schedule.create"}}})
	if err != nil {
		t.Fatal(err)
	}
	a := s.state.Accounts["rules-account"]
	env := s.state.Environments[a.EnvironmentID]
	spec := workflow.Spec{Name: "lookup", AccountID: a.ID, Mode: "http", Transport: "broker", Operations: []string{"lookup"}, ReadOnly: true, TimeoutSeconds: 1, AllowedOrigins: env.Origins, Evidence: []string{"run/event"}, Source: "package main\nfunc main(){}"}
	v, err := s.Workflows.Create(spec)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.Call(ctx, "agent", "workflow.run", map[string]any{"account_id": a.ID, "version_id": v.ID, "input": map[string]any{}})
	if err == nil || !strings.Contains(err.Error(), "not granted") {
		t.Fatal("ungranted job", err)
	}
	if len(s.state.Jobs) != 0 {
		t.Fatal("unauthorized job persisted")
	}
	spec.Transport = "direct"
	spec.Operations = nil
	direct, err := s.Workflows.Create(spec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.enqueue(a, env, "owner", direct.ID, json.RawMessage(`{}`)); err == nil || !strings.Contains(err.Error(), "requires broker") {
		t.Fatal("direct bypass", err)
	}
	access := map[string]any{"account_id": a.ID, "principals": []string{"agent"}, "grants": map[string][]string{"agent": {"workflow.run", "schedule.create"}}, "http_operations": map[string][]string{"agent": {"missing"}}}
	if _, err = s.Call(ctx, "owner", "account.access", access); err == nil {
		t.Fatal("unknown rule delegated")
	}
	access["http_operations"] = map[string][]string{"agent": {"lookup"}}
	if _, err = s.Call(ctx, "owner", "account.access", access); err != nil {
		t.Fatal(err)
	}
	a = s.state.Accounts[a.ID]
	if rules, err := authorizedHTTPRules(a, env, "agent", v.Spec); err != nil || len(rules) != 1 {
		t.Fatal(rules, err)
	}
	// Schedule dispatch rechecks both creator API authority and HTTP grants. This
	// simulated legacy/stale dispatch must fail before launching a binary.
	s.state.Schedules["test"] = Schedule{ID: "test", AccountID: a.ID, Principal: "agent", AccountRevision: a.Revision, VersionID: v.ID, Enabled: true, Next: time.Now().Add(-time.Second), Input: json.RawMessage(`{}`)}
	a.HTTPOperations = nil
	s.state.Accounts[a.ID] = a
	s.Tick(ctx, time.Now())
	if !strings.Contains(s.state.Schedules["test"].LastError, "not granted") || len(s.state.Jobs) != 0 {
		t.Fatal(s.state.Schedules["test"])
	}
	// A continued job retains its initiating principal; owner continuation cannot
	// upgrade a revoked creator's operation authority.
	if _, err = s.launchJob(a, env, Job{ID: "resumed", Principal: "agent", AccountID: a.ID, VersionID: v.ID}); err == nil {
		t.Fatal("recovery upgraded authority")
	}
	if _, err = s.launchJob(a, env, Job{ID: "legacy", AccountID: a.ID, VersionID: v.ID}); err == nil {
		t.Fatal("unattributed legacy job resumed")
	}
}
func TestHTTPRuleEnvironmentBoundary(t *testing.T) {
	s, _ := accountFixture(t)
	rule := broker.Rule{ID: "lookup", URL: "https://example.com/catalog", Method: "GET", Network: "public", ReadOnly: true, MaxCalls: 1, MaxResponseBytes: 1024}
	if _, err := s.Call(context.Background(), "owner", "environment.put", map[string]any{"id": "outside", "kind": "browser", "origins": []string{"https://other.example"}, "http_rules": []broker.Rule{rule}}); err == nil {
		t.Fatal("rule escaped environment")
	}
	a := Account{Principals: []string{"agent"}, HTTPOperations: map[string][]string{"outsider": {"lookup"}}}
	if validateHTTPAccess(a, Environment{HTTPRules: []broker.Rule{rule}}) == nil {
		t.Fatal("outsider grant accepted")
	}
}
