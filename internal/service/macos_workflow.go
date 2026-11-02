package service

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/cua"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/nativebroker"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

func (s *Service) macWorkflowTree(account, run, environment, session string, binding cua.NativeBinding, end evidence.Event, maxAge time.Duration) (cua.NativeSnapshot, error) {
	var tree cua.NativeSnapshot
	bad := errors.New("protected bound macOS workflow observation unavailable")
	age := time.Since(end.Received)
	if end.AccountID != account || end.RunID != run || end.EnvironmentID != environment || end.Kind != "action.end" || end.TargetType != "macos-window" || end.TargetID != strconv.Itoa(binding.WindowID) || end.ProcessID != binding.PID || end.SessionID != session || session == "" || binding.ProcessIdentity == "" || end.Data["tool"] != "desktop_snapshot" || end.Data["succeeded"] != true || age < 0 || age > maxAge {
		return tree, bad
	}
	var refs []string
	if decode(end.Data["artifacts"], &refs) != nil || len(refs) != 1 {
		return tree, bad
	}
	r, id, ok := strings.Cut(refs[0], "/")
	if !ok || r != run {
		return tree, bad
	}
	ui, found := s.findEvent(account, run, id)
	if !found || ui.Kind != "desktop.ui" || ui.Artifact == "" || ui.EnvironmentID != environment || ui.TargetID != end.TargetID || ui.TargetType != end.TargetType || ui.ProcessID != binding.PID || ui.SessionID != session || ui.Sequence >= end.Sequence || len(ui.Links) != 1 || len(end.Links) != 1 || ui.Links[0].ActionID == "" || ui.Links[0].ActionID != end.Links[0].ActionID {
		return tree, bad
	}
	raw, err := s.Evidence.Raw(account, run, ui.Artifact)
	if err != nil || len(raw) > 2<<20 || json.Unmarshal(raw, &tree) != nil || tree.ID == "" || tree.ID != stringArg(end.Data, "snapshot_id") || tree.PID != binding.PID || tree.WindowID != binding.WindowID || tree.WindowTitle != binding.WindowTitle {
		return tree, bad
	}
	return tree, nil
}
func (s *Service) storedMacWorkflowOutcome(a Account, env Environment, ref string, created time.Time, selected ...[]string) (json.RawMessage, cua.NativeBinding, error) {
	var binding cua.NativeBinding
	bad := errors.New("fresh completed protected macOS outcome required")
	run, id, ok := strings.Cut(ref, "/")
	if !ok {
		return nil, binding, bad
	}
	record, err := s.captureRecord(a.ID, run)
	if err != nil || record.EnvironmentID != env.ID || record.State != "completed" || record.cleanupUnresolved() || record.Started.Before(created) {
		return nil, binding, bad
	}
	starts, readErr := s.Evidence.Search(a.ID, evidence.Query{RunID: run, Kind: "capture.start", Limit: 2})
	if readErr != nil || len(starts) != 1 || decode(starts[0].Data["binding"], &binding) != nil || binding.BundleID != env.MacOS.BundleID || binding.WindowTitle != env.MacOS.WindowTitle || binding.PID != record.ProcessID {
		return nil, binding, bad
	}
	end, found := s.findEvent(a.ID, run, id)
	later, laterErr := s.Evidence.Search(a.ID, evidence.Query{RunID: run, After: end.Sequence, Kind: "action.start", Limit: 1})
	if !found || laterErr != nil || end.Received.Before(record.Started) || end.Received.After(record.Ended) || len(later) != 0 {
		return nil, binding, bad
	}
	tree, err := s.macWorkflowTree(a.ID, run, env.ID, starts[0].SessionID, binding, end, 15*time.Minute)
	if err != nil {
		return nil, binding, err
	}
	if env.DesktopPolicy != nil {
		fields := []string{}
		for _, field := range env.DesktopPolicy.Fields {
			fields = append(fields, field.Key)
		}
		if len(selected) == 1 {
			fields = selected[0]
		}
		result, err := projectMacDesktop(*env.DesktopPolicy, tree, fields)
		return result, binding, err
	}
	if env.MacWorkflowPolicy != nil {
		if _, err := macSelectedNode(tree, env.MacWorkflowPolicy.Input); err != nil {
			return nil, binding, err
		}
		if _, err := macSelectedNode(tree, env.MacWorkflowPolicy.Submit); err != nil {
			return nil, binding, err
		}
	}
	result, err := projectMacJSON(macOutcomePolicy(env), tree)
	return result, binding, err
}
func (s *Service) macWorkflowDiscovery(a Account, env Environment, spec workflow.Spec) error {
	for _, ref := range spec.Evidence {
		if _, _, err := s.storedMacWorkflowOutcome(a, env, ref, time.Time{}); err == nil {
			return nil
		}
	}
	return errors.New("completed protected same-environment macOS discovery outcome required")
}

func (s *Service) macWorkflowSnapshot(ctx context.Context, a Account, env Environment, run, owner string, refs *[]string) (cua.NativeSnapshot, error) {
	var tree cua.NativeSnapshot
	// Bounded observation retries never repeat either mutation.
	for attempt := 0; attempt < 5; attempt++ {
		out, err := s.macActionFor(ctx, a.ID, env, map[string]any{"run_id": run, "tool": "desktop_snapshot", "arguments": map[string]any{}}, false, owner)
		if err != nil {
			return tree, err
		}
		ref := out.(map[string]any)["evidence_ref"].(string)
		*refs = append(*refs, ref)
		c, err := s.capture(a.ID, run)
		if err != nil {
			return tree, err
		}
		c.mu.Lock()
		_, id, _ := strings.Cut(ref, "/")
		end, found := s.findEvent(a.ID, run, id)
		if !found || c.MacOS == nil || c.WorkflowOwner != owner || c.LastSnapshot != stringArg(end.Data, "snapshot_id") {
			c.mu.Unlock()
			return tree, errors.New("reserved current native workflow observation required")
		}
		tree, err = s.macWorkflowTree(a.ID, run, env.ID, c.MacOS.Ownership.Session, c.MacOS.Binding, end, 30*time.Second)
		c.mu.Unlock()
		if err != nil {
			return tree, err
		}
		if !tree.Truncated {
			return tree, nil
		}
	}
	return tree, errors.New("five native observations remained truncated")
}
func (s *Service) macWorkflowOperation(a Account, env Environment, run, owner string, refs *[]string, last *json.RawMessage) nativebroker.Operation {
	p := env.MacWorkflowPolicy
	return nativebroker.Operation{ID: p.Operation, ReadOnly: true, MaxCalls: p.MaxCalls, Handle: func(ctx context.Context, args json.RawMessage) (json.RawMessage, error) {
		var values map[string]json.RawMessage
		var value *string
		if len(args) > 32768 || json.Unmarshal(args, &values) != nil || len(values) != 1 || json.Unmarshal(values[p.Argument], &value) != nil || value == nil || len(*value) > p.MaxInputBytes || !utf8.ValidString(*value) || strings.ContainsRune(*value, 0) {
			return nil, errors.New("macOS operation requires its one declared bounded string argument")
		}
		for _, step := range []struct {
			selector MacSelector
			action   string
		}{{p.Input, "set_value"}, {p.Submit, "press"}} {
			tree, err := s.macWorkflowSnapshot(ctx, a, env, run, owner, refs)
			if err != nil {
				return nil, err
			}
			node, err := macSelectedNode(tree, step.selector)
			if err != nil {
				return nil, err
			}
			if node.Enabled == nil || !*node.Enabled {
				return nil, errors.New("native control disabled")
			}
			if step.action == "press" {
				input, e := macSelectedNode(tree, p.Input)
				if e != nil || input.Value != *value {
					return nil, errors.New("native input changed before submit; not dispatched")
				}
			}
			params := map[string]any{"snapshot_id": tree.ID, "ref": node.Token, "action": step.action}
			if step.action == "set_value" {
				params["value"] = *value
			}
			out, err := s.macActionFor(ctx, a.ID, env, map[string]any{"run_id": run, "tool": "desktop_act", "arguments": params}, false, owner)
			if err != nil {
				return nil, err
			}
			*refs = append(*refs, out.(map[string]any)["evidence_ref"].(string))
		}
		for attempt := 0; attempt < 5; attempt++ {
			tree, err := s.macWorkflowSnapshot(ctx, a, env, run, owner, refs)
			if err != nil {
				return nil, err
			}
			result, err := projectMacJSON(*p, tree)
			if err != nil {
				return nil, err
			}
			if macResultMatchesArgument(*p, result, *value) {
				*last = append(json.RawMessage(nil), result...)
				return result, nil
			}
			timer := time.NewTimer(100 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-timer.C:
			}
		}
		return nil, errors.New("native result did not reflect the requested argument; mutation not retried")
	}}
}
func (s *Service) runMacWorkflowVersion(ctx context.Context, a Account, env Environment, run, owner string, v workflow.Version, input json.RawMessage, validation bool) (workflow.Result, error) {
	if env.DesktopPolicy != nil {
		return s.runMacDesktopVersion(ctx, a, env, run, owner, v, input, validation)
	}
	refs := []string{}
	var last json.RawMessage
	result, err := s.Workflows.RunInteractive(ctx, v.ID, input, validation, []nativebroker.Operation{s.macWorkflowOperation(a, env, run, owner, &refs, &last)})
	if err == nil && (len(last) == 0 || !sameDBusJSON(last, result.Output)) {
		err = errors.New("Go output differs from the observed macOS operation result")
	}
	if err == nil {
		tree, e := s.macWorkflowSnapshot(ctx, a, env, run, owner, &refs)
		err = e
		if err == nil {
			actual, e := projectMacJSON(*env.MacWorkflowPolicy, tree)
			err = e
			if err == nil && !sameDBusJSON(actual, result.Output) {
				err = errors.New("Go output differs from independent fresh macOS outcome")
			}
		}
	}
	result.InteractiveEvidence = refs
	return result, err
}
func (s *Service) runMacWorkflowJob(ctx context.Context, a Account, env Environment, j Job, v workflow.Version) (result workflow.Result, err error) {
	if err = authorizeMacWorkflow(a, env, j.Principal, v.Spec); err != nil {
		return
	}
	started, e := s.startMacCapture(ctx, a, env, j.ID)
	if e != nil {
		return result, e
	}
	run := started.(map[string]any)["run_id"].(string)
	defer func() { err = errors.Join(err, s.finishOwnedWorkflowCapture(a.ID, run)) }()
	return s.runMacWorkflowVersion(ctx, a, env, run, j.ID, v, j.Input, false)
}
func (s *Service) validateMacWorkflow(ctx context.Context, a Account, env Environment, principal string, v workflow.Version, args map[string]any) (out any, err error) {
	if err = authorizeMacWorkflow(a, env, principal, v.Spec); err != nil {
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
		var selected [][]string
		if env.DesktopPolicy != nil {
			fields, e := desktopExpectedFields(test.Expected)
			if e != nil {
				return nil, e
			}
			selected = append(selected, fields)
		}
		actual, binding, e := s.storedMacWorkflowOutcome(a, env, test.OutcomeEvidence, v.Created, selected...)
		if e != nil || !sameDBusJSON(actual, test.Expected) {
			return nil, errors.New("expected result differs from fresh protected macOS outcome")
		}
		bindings[i] = binding
	}
	records := []workflow.Validation{}
	runs := []string{}
	for i, test := range cases {
		record, run, caseErr := s.validateMacWorkflowCase(ctx, a, env, v, test, bindings[i])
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
func (s *Service) validateMacWorkflowCase(ctx context.Context, a Account, env Environment, v workflow.Version, test workflow.Validation, prior cua.NativeBinding) (record workflow.Validation, run string, err error) {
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
	result, runErr := s.runMacWorkflowVersion(ctx, a, env, run, owner, v, test.Input, true)
	record = workflow.Validation{Input: test.Input, Expected: test.Expected, Actual: result.Output, OutcomeEvidence: test.OutcomeEvidence, Interactive: result.Interactive, InteractiveEvidence: result.InteractiveEvidence, Execution: result.Execution, At: time.Now().UTC(), Match: runErr == nil && sameDBusJSON(result.Output, test.Expected)}
	if !record.Match {
		return record, run, errors.Join(errors.New("macOS Go result failed protected UI comparison"), runErr)
	}
	return record, run, nil
}
