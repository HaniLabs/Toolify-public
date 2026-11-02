package service

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/cua"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

func (s *Service) validateAppleEvent(ctx context.Context, a Account, env Environment, principal string, v workflow.Version, args map[string]any) (out any, err error) {
	if err = authorizeAppleEvent(a, env, principal, v.Spec); err != nil {
		return nil, err
	}
	if !allowedOperation(a, principal, "evidence.artifact") {
		return nil, errors.New("macOS validation requires evidence.artifact permission")
	}
	var cases []workflow.Validation
	if decode(args["cases"], &cases) != nil || len(cases) < 2 || len(cases) > 20 {
		return nil, errors.New("macOS validation requires 2..20 distinct cases")
	}
	seen := map[string]bool{}
	observedRuns := map[string]bool{}
	bindings := make([]cua.NativeBinding, len(cases))
	for i, test := range cases {
		input, e := comparisonJSON(test.Input)
		if e != nil || seen[string(input)] {
			return nil, errors.New("distinct valid inputs required")
		}
		seen[string(input)] = true
		run, _, ok := strings.Cut(test.OutcomeEvidence, "/")
		if !ok || observedRuns[run] {
			return nil, errors.New("distinct completed outcome captures required")
		}
		observedRuns[run] = true
		for _, ref := range v.Spec.Evidence {
			if strings.HasPrefix(ref, run+"/") {
				return nil, errors.New("fresh validation capture distinct from discovery required")
			}
		}
		actual, binding, e := s.storedMacWorkflowOutcome(a, env, test.OutcomeEvidence, v.Created)
		if e != nil || !sameDBusJSON(actual, test.Expected) {
			return nil, errors.New("expected result differs from fresh protected macOS JSON outcome")
		}
		bindings[i] = binding
	}
	records := []workflow.Validation{}
	runs := []string{}
	for i, test := range cases {
		record, run, caseErr := s.validateAppleEventCase(ctx, a, env, v, test, bindings[i])
		if caseErr != nil {
			if !record.At.IsZero() {
				record.Match = false
				_, saveErr := s.Workflows.RecordValidation(v.ID, record)
				caseErr = errors.Join(caseErr, saveErr)
			}
			return nil, caseErr
		}
		records = append(records, record)
		runs = append(runs, run)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil || s.state.Accounts[a.ID].Revision != a.Revision || s.activityLocked(a.ID).blocked {
		return nil, errors.New("macOS validation authority changed before promotion")
	}
	for _, run := range runs {
		if r := s.state.Captures[run]; r.State != "completed" || r.cleanupUnresolved() {
			return nil, errors.New("macOS validation cleanup changed before promotion")
		}
	}
	for _, record := range records {
		v, err = s.Workflows.RecordValidation(v.ID, record)
		if err != nil {
			return nil, err
		}
	}
	return v, nil
}

// Each comparison owns a fresh Cua session and its own capture budget. The app
// persists, so process/window identity must still match the independent outcome.
func (s *Service) validateAppleEventCase(ctx context.Context, a Account, env Environment, v workflow.Version, test workflow.Validation, prior cua.NativeBinding) (record workflow.Validation, run string, err error) {
	started, e := s.startMacCapture(ctx, a, env, "")
	if e != nil {
		return record, "", e
	}
	run = started.(map[string]any)["run_id"].(string)
	defer func() {
		err = errors.Join(err, s.finishOwnedWorkflowCapture(a.ID, run))
		if err != nil {
			record.Match = false
		}
	}()
	c, e := s.capture(a.ID, run)
	if e != nil {
		return record, run, e
	}
	owner := evidence.ID()
	c.mu.Lock()
	c.WorkflowOwner = owner
	binding := c.MacOS.Binding
	c.mu.Unlock()
	if prior != binding {
		return record, run, errors.New("macOS app process/window changed since validation observation")
	}
	result, runErr := s.runAppleEventVersion(ctx, a, env, run, owner, v, test.Input, true)
	record = workflow.Validation{Input: test.Input, Expected: test.Expected, Actual: result.Output, OutcomeEvidence: test.OutcomeEvidence, NativeOutcome: "macos.appleevent.json", Native: result.Native, NativeEvidence: result.NativeEvidence, Execution: result.Execution, At: time.Now().UTC(), Match: runErr == nil && sameDBusJSON(result.Output, test.Expected)}
	if !record.Match {
		return record, run, errors.Join(errors.New("macOS Go result failed protected UI comparison"), runErr)
	}
	return record, run, nil
}
