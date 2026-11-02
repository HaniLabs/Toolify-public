package service

import (
	"strings"
	"testing"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

func TestScopedBrowserWorkflowsRequireBothAuthorityFamilies(t *testing.T) {
	a, env := scopedTestPolicy("http://127.0.0.1:7320")
	ui := interactiveEnvironment()
	env.InteractivePolicy = ui.InteractivePolicy
	env.Profile = "named"
	a.SignInURL = "http://127.0.0.1:7320/"
	a.Principals = []string{"agent"}
	a.InteractiveOperations = map[string][]string{"agent": {"browser.snapshot"}}
	a.HTTPOperations = map[string][]string{"agent": {"read"}}
	for _, mode := range []string{"interactive", "hybrid"} {
		spec := workflow.Spec{Mode: mode, Transport: "cua", ReadOnly: true, RequiresAuth: true, Operations: []string{"browser.snapshot"}, InteractivePolicySHA256: interactivePolicyHash(env)}
		if mode == "hybrid" {
			spec.Transport = "hybrid"
			spec.Operations = append(spec.Operations, "read")
			spec.HybridPolicySHA256 = hybridPolicyHash(env)
		}
		if _, err := authorizedWorkflowRules(a, env, "agent", spec); err != nil {
			t.Fatal(mode, err)
		}
		bad := a
		bad.InteractiveOperations = nil
		if _, err := authorizedWorkflowRules(bad, env, "agent", spec); err == nil || !strings.Contains(err.Error(), "not granted") {
			t.Fatal("missing UI authority accepted", mode, err)
		}
		if mode == "hybrid" {
			bad = a
			bad.HTTPOperations = nil
			if _, err := authorizedWorkflowRules(bad, env, "agent", spec); err == nil || !strings.Contains(err.Error(), "not granted") {
				t.Fatal("missing HTTP authority accepted", err)
			}
		}
		for _, change := range []string{"unnamed", "sign-in-origin", "unauthenticated", "write"} {
			bad, e, s := a, env, spec
			switch change {
			case "unnamed":
				e.Profile = ""
			case "sign-in-origin":
				bad.SignInURL = "https://elsewhere.test/"
			case "unauthenticated":
				s.RequiresAuth = false
			case "write":
				s.ReadOnly = false
			}
			if _, err := authorizedWorkflowRules(bad, e, "owner", s); err == nil {
				t.Fatal("invalid authority admitted", mode, change)
			}
		}
	}
}

func TestScopedInteractivePublicPolicyKeepsEveryPageOnIdentityOrigin(t *testing.T) {
	a, env := scopedTestPolicy("https://api.example.test")
	env.HTTPRules[0].Network = "public"
	env.InteractivePolicy = interactiveEnvironment().InteractivePolicy
	for key := range env.InteractivePolicy.Pages {
		env.InteractivePolicy.Pages[key] = "https://api.example.test/"
	}
	env.Profile = "named"
	a.SignInURL = "https://api.example.test/login"
	spec := workflow.Spec{Mode: "interactive", Transport: "cua", ReadOnly: true, RequiresAuth: true, Operations: []string{"browser.snapshot"}, InteractivePolicySHA256: interactivePolicyHash(env)}
	if _, err := authorizedWorkflowRules(a, env, "owner", spec); err != nil {
		t.Fatal(err)
	}
	for key := range env.InteractivePolicy.Pages {
		env.InteractivePolicy.Pages[key] = "https://other.example.test/"
	}
	env.Origins = append(env.Origins, "https://other.example.test")
	spec.InteractivePolicySHA256 = interactivePolicyHash(env)
	if _, err := authorizedWorkflowRules(a, env, "owner", spec); err == nil {
		t.Fatal("authenticated UI pages crossed credential origin")
	}
}
