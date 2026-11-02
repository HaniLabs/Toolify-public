package service

import (
	"errors"
	"fmt"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/broker"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

func validateHTTPRules(env Environment) error {
	if err := env.HTTPProxy.Validate(); err != nil {
		return err
	}
	if env.HTTPProxy != nil && (env.Kind != "browser" || len(env.HTTPRules) == 0) {
		return errors.New("http_proxy requires a browser environment with declared HTTP read operations; browser traffic is not routed")
	}
	if len(env.HTTPRules) > 32 {
		return errors.New("at most 32 HTTP operations per environment")
	}
	seen := map[string]bool{}
	for _, r := range env.HTTPRules {
		if r.Proxy != nil {
			return errors.New("configure http_proxy on the environment, not per-operation proxy overrides")
		}
		r.Proxy = env.HTTPProxy
		if err := broker.Validate(r); err != nil {
			return err
		}
		if seen[r.ID] || !contains(env.Origins, broker.Origin(r.URL)) {
			return errors.New("duplicate HTTP operation or origin outside environment")
		}
		seen[r.ID] = true
	}
	return nil
}
func validateHTTPAccess(a Account, env Environment) error {
	known := map[string]bool{}
	for _, r := range env.HTTPRules {
		known[r.ID] = true
	}
	for principal, ops := range a.HTTPOperations {
		if !contains(a.Principals, principal) {
			return errors.New("HTTP grant principal is not selected for account")
		}
		seen := map[string]bool{}
		for _, op := range ops {
			if !known[op] || seen[op] {
				return errors.New("unknown or duplicate HTTP operation grant")
			}
			seen[op] = true
		}
	}
	return nil
}
func authorizedHTTPRules(a Account, env Environment, principal string, spec workflow.Spec) ([]broker.Rule, error) {
	if err := scopedCookieWorkflow(a, spec); err != nil {
		return nil, err
	}
	if a.CredentialMode == "bearer" && (spec.Mode != "http" || spec.Transport != "broker" || !spec.ReadOnly || !spec.RequiresAuth) {
		return nil, errors.New("bearer accounts require authenticated read-only HTTP broker workflows")
	}
	if spec.Transport != "broker" {
		if len(env.HTTPRules) > 0 {
			return nil, errors.New("environment with HTTP rules requires broker transport")
		}
		return nil, nil // legacy controlled loopback fixtures only; Manager enforces loopback
	}
	rules := []broker.Rule{}
	for _, op := range spec.Operations {
		if principal != "owner" && (!contains(a.Principals, principal) || !contains(a.HTTPOperations[principal], op)) {
			return nil, fmt.Errorf("HTTP operation not granted: %s", op)
		}
		found := false
		for _, rule := range env.HTTPRules {
			if rule.ID == op {
				rule.Proxy = env.HTTPProxy
				if spec.ReadOnly != (rule.Write == nil) || !spec.ReadOnly && (len(spec.Operations) != 1 || !spec.RequiresAuth || a.ExpectedIdentity == "") {
					return nil, errors.New("workflow read/write contract conflicts with declared HTTP operation")
				}
				if !contains(spec.AllowedOrigins, broker.Origin(rule.URL)) || rule.Auth && !spec.RequiresAuth {
					return nil, errors.New("HTTP operation conflicts with workflow origin/auth contract")
				}
				rules = append(rules, rule)
				found = true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("HTTP operation not configured: %s", op)
		}
	}
	return rules, nil
}
