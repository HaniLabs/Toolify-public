package service

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/nativebroker"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/spaces"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

// Caller holds capture.mu. Values come only from encrypted evidence produced by
// the coordinator, never a submitted expected object or the executable's output.
func (s *Service) desktopProjection(account string, env Environment, c *Capture, ref string, fields []string) (json.RawMessage, error) {
	run, id, ok := strings.Cut(ref, "/")
	if !ok || run != c.Scope.RunID || c.Scope.EnvironmentID != env.ID || env.DesktopPolicy == nil {
		return nil, errors.New("desktop evidence scope mismatch")
	}
	end, found := s.findEvent(account, run, id)
	if !found {
		return nil, errors.New("desktop evidence missing")
	}
	raw, err := s.protectedDesktopSnapshot(account, c, end)
	if err != nil {
		return nil, err
	}
	var tree spaces.Snapshot
	if json.Unmarshal(raw, &tree) != nil || tree.ID != c.LastSnapshot {
		return nil, errors.New("desktop snapshot identity mismatch")
	}
	return projectDesktop(*env.DesktopPolicy, tree, fields)
}
func (s *Service) freshDesktopProjection(ctx context.Context, a Account, env Environment, run, owner string, fields []string) (json.RawMessage, string, error) {
	out, err := s.spaceActionFor(ctx, a.ID, env, map[string]any{"run_id": run, "tool": "desktop_snapshot", "arguments": map[string]any{}}, false, owner)
	if err != nil {
		return nil, "", err
	}
	ref := out.(map[string]any)["evidence_ref"].(string)
	c, err := s.capture(a.ID, run)
	if err != nil {
		return nil, ref, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	raw, err := s.desktopProjection(a.ID, env, c, ref, fields)
	return raw, ref, err
}
func (s *Service) desktopOperation(a Account, env Environment, run, owner string, refs *[]string) nativebroker.Operation {
	return nativebroker.Operation{ID: desktopReadOperation, ReadOnly: true, MaxCalls: env.DesktopPolicy.MaxCalls, Handle: func(ctx context.Context, args json.RawMessage) (json.RawMessage, error) {
		fields, err := desktopReadFields(args)
		if err != nil {
			return nil, err
		}
		// Validate declared keys before observing the app or consuming capture budget.
		seen := map[string]bool{}
		for _, key := range fields {
			found := false
			for _, f := range env.DesktopPolicy.Fields {
				found = found || key == f.Key
			}
			if !found || seen[key] {
				return nil, errors.New("unknown or repeated desktop field")
			}
			seen[key] = true
		}
		result, ref, err := s.freshDesktopProjection(ctx, a, env, run, owner, fields)
		if ref != "" {
			*refs = append(*refs, ref)
		}
		return result, err
	}}
}
func (s *Service) runDesktopJob(ctx context.Context, a Account, env Environment, j Job, v workflow.Version) (result workflow.Result, err error) {
	if err = authorizeDesktop(a, env, j.Principal, v.Spec); err != nil {
		return
	}
	started, e := s.startSpaceCapture(ctx, a, env, j.ID)
	if e != nil {
		return result, e
	}
	run := started.(map[string]any)["run_id"].(string)
	defer func() { err = errors.Join(err, s.finishOwnedWorkflowCapture(a.ID, run)) }()
	refs := []string{}
	result, err = s.Workflows.RunInteractive(ctx, v.ID, j.Input, false, []nativebroker.Operation{s.desktopOperation(a, env, run, j.ID, &refs)})
	if err == nil {
		var fields []string
		fields, err = desktopExpectedFields(result.Output)
		if err == nil {
			actual, ref, e := s.freshDesktopProjection(ctx, a, env, run, j.ID, fields)
			if ref != "" {
				refs = append(refs, ref)
			}
			err = e
			if err == nil && !equalJSON(actual, result.Output) {
				err = errors.New("Go output differs from fresh Linux accessibility values")
			}
		}
	}
	result.InteractiveEvidence = refs
	return
}
func (s *Service) validateDesktop(ctx context.Context, a Account, env Environment, principal string, v workflow.Version, args map[string]any) (any, error) {
	if err := authorizeDesktop(a, env, principal, v.Spec); err != nil {
		return nil, err
	}
	if !allowedOperation(a, principal, "evidence.artifact") {
		return nil, errors.New("desktop validation requires evidence.artifact permission")
	}
	var cases []workflow.Validation
	if decode(args["cases"], &cases) != nil || len(cases) < 2 || len(cases) > 20 {
		return nil, errors.New("desktop validation requires 2..20 distinct cases")
	}
	run := ""
	seen := map[string]bool{}
	for _, test := range cases {
		canonical, err := comparisonJSON(test.Input)
		if err != nil {
			return nil, errors.New("invalid validation input")
		}
		if seen[string(canonical)] {
			return nil, errors.New("distinct validation inputs required")
		}
		seen[string(canonical)] = true
		r, _, ok := strings.Cut(test.OutcomeEvidence, "/")
		if !ok || r == "" || run != "" && run != r {
			return nil, errors.New("one active validation capture required")
		}
		run = r
		if _, err := desktopExpectedFields(test.Expected); err != nil {
			return nil, err
		}
		for _, ref := range v.Spec.Evidence {
			if strings.HasPrefix(ref, run+"/") {
				return nil, errors.New("validation capture must be distinct from discovery")
			}
		}
	}
	c, err := s.capture(a.ID, run)
	if err != nil {
		return nil, err
	}
	owner := evidence.ID()
	c.mu.Lock()
	if c.Desktop == nil || c.TaskID != "" || c.WorkflowOwner != "" || c.Scope.EnvironmentID != env.ID {
		c.mu.Unlock()
		return nil, errors.New("unreserved standalone Linux capture required")
	}
	for _, test := range cases {
		fields, _ := desktopExpectedFields(test.Expected)
		actual, e := s.desktopProjection(a.ID, env, c, test.OutcomeEvidence, fields)
		if e != nil || !equalJSON(actual, test.Expected) {
			c.mu.Unlock()
			return nil, errors.New("expected fields do not match current protected Linux UI")
		}
	}
	c.WorkflowOwner = owner
	c.mu.Unlock()
	defer func() { c.mu.Lock(); c.WorkflowOwner = ""; c.mu.Unlock() }()
	results := []workflow.Validation{}
	for _, test := range cases {
		fields, _ := desktopExpectedFields(test.Expected)
		before, beforeRef, beforeErr := s.freshDesktopProjection(ctx, a, env, run, owner, fields)
		refs := []string{beforeRef}
		var result workflow.Result
		runErr := beforeErr
		if runErr == nil && !equalJSON(before, test.Expected) {
			runErr = errors.New("Linux UI changed before execution")
		}
		if runErr == nil {
			result, runErr = s.Workflows.RunInteractive(ctx, v.ID, test.Input, true, []nativebroker.Operation{s.desktopOperation(a, env, run, owner, &refs)})
		}
		after, afterRef, afterErr := s.freshDesktopProjection(ctx, a, env, run, owner, fields)
		if afterRef != "" {
			refs = append(refs, afterRef)
		}
		// Construct a trusted record; never retain caller-provided audit/actual data.
		record := workflow.Validation{Input: test.Input, Expected: test.Expected, Actual: result.Output, OutcomeEvidence: afterRef, Interactive: result.Interactive, InteractiveEvidence: refs, Execution: result.Execution, At: time.Now().UTC()}
		record.Match = runErr == nil && afterErr == nil && equalJSON(after, test.Expected) && equalJSON(result.Output, test.Expected)
		results = append(results, record)
		if !record.Match {
			_, saveErr := s.Workflows.RecordValidation(v.ID, record)
			return nil, errors.Join(errors.New("Linux workflow failed fresh accessibility comparison"), runErr, afterErr, saveErr)
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.captures[run] != c || s.state.Captures[run].State != "running" || s.state.Accounts[a.ID].Revision != a.Revision || s.activityLocked(a.ID).blocked {
		return nil, errors.New("desktop validation authority or capture changed")
	}
	for _, record := range results {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		v, err = s.Workflows.RecordValidation(v.ID, record)
		if err != nil {
			return nil, err
		}
	}
	return v, nil
}
