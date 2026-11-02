package service

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/broker"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/interactive"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

func browserWorkflowMode(mode string) bool { return mode == "interactive" || mode == "hybrid" }
func hybridPolicyHash(env Environment) string {
	policy := map[string]any{"environment_id": env.ID, "policy": env.InteractivePolicy, "http_rules": env.HTTPRules, "origins": env.Origins}
	if env.HTTPProxy != nil {
		policy["http_proxy"] = env.HTTPProxy
	}
	raw, _ := json.Marshal(policy)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
func authorizeHybrid(a Account, env Environment, principal string, spec workflow.Spec) ([]broker.Rule, error) {
	if env.InteractivePolicy != nil && env.InteractivePolicy.CompositePage != nil {
		return nil, errors.New("composite browser policy does not support hybrid workflows")
	}
	if spec.Mode != "hybrid" || spec.Transport != "hybrid" || !spec.ReadOnly || len(spec.AllowedOrigins) != 0 || spec.HybridPolicySHA256 != hybridPolicyHash(env) {
		return nil, errors.New("unsupported hybrid workflow contract or policy binding")
	}
	ui, api := []string{}, []string{}
	for _, id := range spec.Operations {
		if contains(interactive.OperationIDs, id) {
			ui = append(ui, id)
		} else {
			if strings.HasPrefix(id, "browser.") {
				return nil, errors.New("reserved hybrid browser operation")
			}
			api = append(api, id)
		}
	}
	if len(ui) == 0 || len(api) == 0 || len(api) > 28 {
		return nil, errors.New("hybrid requires declared Cua and bounded HTTP operations")
	}
	uiSpec := spec
	uiSpec.Mode = "interactive"
	uiSpec.Transport = "cua"
	uiSpec.Operations = ui
	uiSpec.InteractivePolicySHA256 = interactivePolicyHash(env)
	if err := authorizeInteractive(a, env, principal, uiSpec); err != nil {
		return nil, err
	}
	httpSpec := spec
	httpSpec.Mode = "http"
	httpSpec.Transport = "broker"
	httpSpec.Operations = api
	httpSpec.AllowedOrigins = env.Origins
	rules, err := authorizedHTTPRules(a, env, principal, httpSpec)
	if err != nil {
		return nil, err
	}
	for _, r := range rules {
		if broker.Validate(r) != nil || r.Write != nil || !r.ReadOnly || r.MaxResponseBytes > 512<<10 || r.Auth && broker.Origin(r.URL) != broker.Origin(a.IdentityURL) {
			return nil, errors.New("hybrid HTTP rule exceeds read-only response or credential authority")
		}
	}
	return rules, nil
}
