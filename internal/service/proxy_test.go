package service

import (
	"context"
	"testing"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/broker"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

func TestEnvironmentProxyPersistsAndCannotBeOverridden(t *testing.T) {
	s, root := accountFixture(t)
	ctx := context.Background()
	rule := broker.Rule{ID: "lookup", URL: "https://example.com/read", Method: "GET", Network: "public", ReadOnly: true, MaxCalls: 1, MaxResponseBytes: 1024}
	args := map[string]any{"id": "routed", "kind": "browser", "origins": []string{"https://example.com"}, "http_proxy": map[string]any{"kind": "socks5", "address": "127.0.0.1:1080"}, "http_rules": []broker.Rule{rule}}
	if _, err := s.Call(ctx, "agent", "environment.put", args); err == nil {
		t.Fatal("agent selected route")
	}
	if _, err := s.Call(ctx, "owner", "environment.put", args); err != nil {
		t.Fatal(err)
	}
	args["http_proxy"] = map[string]any{"kind": "socks5", "address": "127.0.0.1:1081"}
	if _, err := s.Call(ctx, "owner", "environment.put", args); err == nil {
		t.Fatal("environment route mutated")
	}
	s.Close()
	s, err := New(root, "go", "unavailable")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	env := s.state.Environments["routed"]
	if env.HTTPProxy == nil || env.HTTPProxy.Address != "127.0.0.1:1080" {
		t.Fatal("route lost")
	}
	spec := workflow.Spec{Mode: "http", Transport: "broker", ReadOnly: true, Operations: []string{"lookup"}, AllowedOrigins: env.Origins}
	rules, err := authorizedHTTPRules(Account{}, env, "owner", spec)
	if err != nil || len(rules) != 1 || rules[0].Proxy.Address != env.HTTPProxy.Address {
		t.Fatal("route not bound to execution", err)
	}
	if env.HTTPRules[0].Proxy != nil {
		t.Fatal("route injection mutated persisted rules")
	}
	spec.Transport = "direct"
	if _, err = authorizedHTTPRules(Account{}, env, "owner", spec); err == nil {
		t.Fatal("direct route bypass")
	}
	env.HTTPRules[0].Proxy = &broker.Proxy{Kind: "socks5", Address: "127.0.0.1:1081"}
	if validateHTTPRules(env) == nil {
		t.Fatal("per-operation route override accepted")
	}
	for _, key := range []string{"password", "username", "bypass"} {
		args["id"] = "invalid"
		args["http_proxy"] = map[string]any{"kind": "socks5", "address": "127.0.0.1:1080", key: "ignored"}
		if _, err = s.Call(ctx, "owner", "environment.put", args); err == nil {
			t.Fatal("unsupported route field silently accepted", key)
		}
	}
}
func TestProxyBindsBearerIdentityAndHybridPolicy(t *testing.T) {
	env := hybridEnvironment()
	before := hybridPolicyHash(env)
	env.HTTPProxy = &broker.Proxy{Kind: "socks5", Address: "127.0.0.1:1080"}
	if hybridPolicyHash(env) == before {
		t.Fatal("hybrid policy omitted route")
	}
	a := Account{CredentialMode: "bearer", ExpectedIdentity: "alice", IdentityURL: env.Origins[0] + "/identity"}
	rule, err := bearerIdentityRule(a, env)
	if err != nil || rule.Proxy != env.HTTPProxy {
		t.Fatal("identity bypasses route", err)
	}
	env.Kind = "android-emulator"
	if validateHTTPRules(env) == nil {
		t.Fatal("browser proxy accepted for native device")
	}
}
