package service

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/broker"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/hybrid"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

// Interactive and hybrid modes share exclusive capture ownership, protected UI
// comparisons and recovery. They retain separate broker capabilities and audits.
func (s *Service) executeBrowserWorkflow(ctx context.Context, a Account, env Environment, principal string, v workflow.Version, input json.RawMessage, validation bool, run, owner string) (workflow.Result, error) {
	if v.Spec.Mode == "interactive" {
		adapter, err := s.interactiveAdapter(a, env, run, owner, input)
		if err != nil {
			return workflow.Result{}, err
		}
		ops, err := adapter.Operations(v.Spec.Operations)
		if err != nil {
			return workflow.Result{}, err
		}
		result, err := s.Workflows.RunInteractive(ctx, v.ID, input, validation, ops)
		result.InteractiveEvidence = adapter.Evidence()
		return result, err
	}
	if env.InteractivePolicy != nil && env.InteractivePolicy.CompositePage != nil {
		return workflow.Result{}, errors.New("composite browser policy does not support hybrid workflows")
	}
	rules, err := authorizeHybrid(a, env, principal, v.Spec)
	if err != nil {
		return workflow.Result{}, err
	}
	credentials := func(c context.Context) (hybrid.Credential, error) {
		material, err := s.handoffMaterial(c, a, env, run)
		return hybrid.Credential{Cookie: material.Cookie, Cookies: material.Cookies, Origin: material.Origin, Expires: material.Expires}, err
	}
	record := func(audit broker.Audit) (string, error) {
		ev, err := s.Evidence.Append(evidence.Event{RunID: run, AccountID: a.ID, EnvironmentID: env.ID, Kind: "hybrid.http", Clock: evidence.Clock{Source: "host-wall", Normalized: time.Now().UTC(), Basis: "same coordinator host"}, Data: map[string]any{"audit": audit, "workflow_owner": owner, "version_id": v.ID, "relationship": "host-issued fixed HTTP read; UI outcome checked separately"}}, nil)
		return run + "/" + ev.ID, err
	}
	adapter, err := hybrid.NewWithCredentials(*env.InteractivePolicy, rules, s.browserInvoke(a, env, run, owner), credentials, record)
	if err != nil {
		return workflow.Result{}, err
	}
	ops, err := adapter.Operations(v.Spec.Operations)
	if err != nil {
		return workflow.Result{}, err
	}
	result, err := s.Workflows.RunHybrid(ctx, v.ID, input, validation, ops)
	result.HybridEvidence = adapter.Evidence()
	report := adapter.HTTPReport()
	result.Broker = &report
	if report.NeedsSignIn {
		err = errors.New("needs-sign-in: hybrid browser credentials or authenticated HTTP operation require recovery")
	}
	return result, err
}
func appendBrowserEvidence(result *workflow.Result, mode, ref string) {
	if mode == "hybrid" {
		result.HybridEvidence = append(result.HybridEvidence, ref)
	} else {
		result.InteractiveEvidence = append(result.InteractiveEvidence, ref)
	}
}
