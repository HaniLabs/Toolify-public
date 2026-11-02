package service

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/broker"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

func hybridEnvironment() Environment {
	env := interactiveEnvironment()
	env.HTTPRules = []broker.Rule{{ID: "catalog.lookup", URL: "http://127.0.0.1:7320/api/catalog", Method: "GET", Network: "loopback", ReadOnly: true, MaxCalls: 2, MaxResponseBytes: 65536}}
	return env
}
func hybridSpec(env Environment) workflow.Spec {
	return workflow.Spec{Mode: "hybrid", Transport: "hybrid", ReadOnly: true, Operations: []string{"browser.snapshot", "catalog.lookup"}, HybridPolicySHA256: hybridPolicyHash(env)}
}
func TestHybridRequiresBothAuthorityFamiliesAndImmutablePolicy(t *testing.T) {
	env := hybridEnvironment()
	spec := hybridSpec(env)
	a := Account{Principals: []string{"agent"}, InteractiveOperations: map[string][]string{"agent": {"browser.snapshot"}}, HTTPOperations: map[string][]string{"agent": {"catalog.lookup"}}}
	if _, err := authorizeHybrid(a, env, "agent", spec); err != nil {
		t.Fatal(err)
	}
	for _, family := range []string{"ui", "http"} {
		copy := a
		if family == "ui" {
			copy.InteractiveOperations = nil
		} else {
			copy.HTTPOperations = nil
		}
		if _, err := authorizeHybrid(copy, env, "agent", spec); err == nil || !strings.Contains(err.Error(), "not granted") {
			t.Fatal("missing grant accepted", family, err)
		}
	}
	for _, change := range []string{"UI policy", "HTTP path", "origins"} {
		modified := hybridEnvironment()
		switch change {
		case "UI policy":
			modified.InteractivePolicy.MaxCalls++
		case "HTTP path":
			modified.HTTPRules[0].URL += "/other"
		case "origins":
			modified.Origins = append(modified.Origins, "http://127.0.0.1:7321")
		}
		if _, err := authorizeHybrid(a, modified, "owner", spec); err == nil {
			t.Fatal("policy drift accepted", change)
		}
	}
	for _, ops := range [][]string{{"browser.snapshot"}, {"catalog.lookup"}, {"browser.snapshot", "browser.unknown"}, {"browser.snapshot", "unknown"}} {
		modified := spec
		modified.Operations = ops
		if _, err := authorizeHybrid(a, env, "owner", modified); err == nil {
			t.Fatal("incomplete or unknown authority", ops)
		}
	}
	for _, change := range []string{"response", "write", "direct origin"} {
		modified := hybridEnvironment()
		selected := hybridSpec(modified)
		switch change {
		case "response":
			modified.HTTPRules[0].MaxResponseBytes = 1 << 20
		case "write":
			modified.HTTPRules[0].ReadOnly = false
		case "direct origin":
			selected.AllowedOrigins = modified.Origins
		}
		selected.HybridPolicySHA256 = hybridPolicyHash(modified)
		if _, err := authorizeHybrid(a, modified, "owner", selected); err == nil {
			t.Fatal("excess authority", change)
		}
	}
	env.Profile = "named"
	env.HTTPRules[0].Auth = true
	a.ExpectedIdentity = "fixture-alice"
	a.IdentityURL = "http://127.0.0.1:7320/api/whoami"
	a.SignInURL = "http://127.0.0.1:7320/"
	spec = hybridSpec(env)
	spec.RequiresAuth = true
	if _, err := authorizeHybrid(a, env, "agent", spec); err != nil {
		t.Fatal(err)
	}
	env.HTTPRules[0].URL = "http://127.0.0.1:7321/api/catalog"
	env.Origins = append(env.Origins, "http://127.0.0.1:7321")
	spec.HybridPolicySHA256 = hybridPolicyHash(env)
	if _, err := authorizeHybrid(a, env, "owner", spec); err == nil {
		t.Fatal("cookie authority crossed origins")
	}
}
func TestHybridProductAdmissionAndScheduledGrantRecheck(t *testing.T) {
	s, _ := accountFixture(t)
	ctx := context.Background()
	env := hybridEnvironment()
	args := map[string]any{"account_id": "a", "name": "hybrid", "mode": "hybrid", "transport": "hybrid", "read_only": true, "operations": []string{"browser.snapshot", "catalog.lookup"}, "evidence": []string{"run/event"}, "timeout_seconds": 10, "source": "package main;func main(){}"}
	if _, err := s.Call(ctx, "owner", "workflow.create", args); err == nil {
		t.Fatal("missing UI policy accepted")
	}
	if _, err := s.Call(ctx, "owner", "environment.put", mustMap(t, env)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Call(ctx, "owner", "account.put", map[string]any{"id": "ui", "environment_id": "ui", "principals": []string{"agent"}, "grants": map[string][]string{"agent": {"workflow.create", "workflow.run", "workflow.validate"}}, "interactive_operations": map[string][]string{"agent": {"browser.snapshot"}}, "http_operations": map[string][]string{"agent": {"catalog.lookup"}}}); err != nil {
		t.Fatal(err)
	}
	ev, err := s.Evidence.Append(evidence.Event{RunID: "discovery", AccountID: "ui", EnvironmentID: "ui", Kind: "action.end"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	args["account_id"] = "ui"
	args["evidence"] = []string{"discovery/" + ev.ID}
	value, err := s.Call(ctx, "agent", "workflow.create", args)
	if err != nil {
		t.Fatal(err)
	}
	v := value.(workflow.Version)
	if v.Spec.HybridPolicySHA256 != hybridPolicyHash(env) {
		t.Fatal("combined policy not bound")
	}
	if _, err = s.Call(ctx, "agent", "workflow.run", map[string]any{"account_id": "ui", "version_id": v.ID, "input": map[string]any{}}); err == nil || !strings.Contains(err.Error(), "built and validated") {
		t.Fatal("unvalidated run admitted", err)
	}
	if len(s.state.Captures) != 0 {
		t.Fatal("refusal launched browser")
	}
	if _, err = s.Call(ctx, "agent", "workflow.validate", map[string]any{"account_id": "ui", "version_id": v.ID, "cases": []any{}}); err == nil || !strings.Contains(err.Error(), "evidence.artifact") {
		t.Fatal("protected evidence permission bypassed", err)
	}
	for _, family := range []string{"ui", "http"} {
		a := s.state.Accounts["ui"]
		a.InteractiveOperations = map[string][]string{"agent": {"browser.snapshot"}}
		a.HTTPOperations = map[string][]string{"agent": {"catalog.lookup"}}
		if family == "ui" {
			a.InteractiveOperations = nil
		} else {
			a.HTTPOperations = nil
		}
		s.state.Accounts["ui"] = a
		id := "stale-" + family
		s.state.Schedules[id] = Schedule{ID: id, AccountID: "ui", Principal: "agent", AccountRevision: a.Revision, VersionID: v.ID, Enabled: true, Next: time.Now().Add(-time.Second), Input: json.RawMessage(`{}`)}
		s.Tick(ctx, time.Now())
		if !strings.Contains(s.state.Schedules[id].LastError, "not granted") || len(s.state.Jobs) != 0 {
			t.Fatal("schedule bypassed grant", family)
		}
	}
}
