package service

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/nativebroker"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

// Native callbacks contain fixed adapter operations. Neither saved source nor
// caller arguments choose a device, executable, shell command or artifact path.
func (s *Service) nativeOperation(a Account, env Environment, run, owner string, refs *[]string) nativebroker.Operation {
	return nativebroker.Operation{ID: batteryOperation, ReadOnly: true, MaxCalls: 1, Handle: func(ctx context.Context, args json.RawMessage) (json.RawMessage, error) {
		var params map[string]json.RawMessage
		if json.Unmarshal(args, &params) != nil || params == nil || len(params) != 0 {
			return nil, errors.New("battery read requires empty arguments")
		}
		action, err := s.androidActionFor(ctx, a.ID, env, map[string]any{"run_id": run, "tool": "android_battery", "arguments": map[string]any{}}, false, owner)
		if err != nil {
			return nil, err
		}
		var end struct {
			Evidence  string   `json:"evidence_ref"`
			Artifacts []string `json:"artifacts"`
		}
		if decode(action, &end) != nil || len(end.Artifacts) != 1 {
			return nil, errors.New("native evidence unavailable")
		}
		artifactRun, id, ok := strings.Cut(end.Artifacts[0], "/")
		ev, found := s.findEvent(a.ID, artifactRun, id)
		if !ok || artifactRun != run || !found || ev.Kind != "android.battery" || ev.EnvironmentID != env.ID {
			return nil, errors.New("native artifact scope mismatch")
		}
		raw, err := s.Evidence.Raw(a.ID, run, ev.Artifact)
		if err != nil {
			return nil, err
		}
		var reading struct {
			Level  *int `json:"level"`
			Scale  *int `json:"scale"`
			Status *int `json:"status"`
		}
		if json.Unmarshal(raw, &reading) != nil || reading.Level == nil || reading.Scale == nil || reading.Status == nil || *reading.Scale != 100 || *reading.Level < 0 || *reading.Level > 100 || *reading.Status < 1 || *reading.Status > 5 {
			return nil, errors.New("native reading outside contract")
		}
		*refs = append(*refs, end.Evidence)
		return json.Marshal(reading)
	}}
}

func (s *Service) runNativeJob(ctx context.Context, a Account, env Environment, j Job, v workflow.Version) (result workflow.Result, err error) {
	if err = authorizeNative(a, env, j.Principal, v.Spec); err != nil {
		return
	}
	started, e := s.startAndroidCaptureFor(ctx, a, env, j.ID)
	if e != nil {
		return result, e
	}
	run := started.(map[string]any)["run_id"].(string)
	// Even cancellation must join the device teardown before releasing the job's lease.
	defer func() { err = errors.Join(err, s.finishOwnedWorkflowCapture(a.ID, run)) }()
	refs := []string{}
	result, err = s.Workflows.RunApplication(ctx, v.ID, j.Input, false, []nativebroker.Operation{s.nativeOperation(a, env, run, j.ID, &refs)})
	result.NativeEvidence = refs
	return
}
func (s *Service) finishOwnedWorkflowCapture(account, run string) error {
	s.mu.Lock()
	done := s.captureDone[run]
	s.mu.Unlock()
	s.stopCapture(account, run)
	if done != nil {
		<-done
	}
	record, err := s.captureRecord(account, run)
	if err != nil {
		return err
	}
	if record.cleanupUnresolved() {
		return errors.New("workflow runtime cleanup remains unverified: " + record.CleanupError)
	}
	if record.State != "completed" {
		return errors.New("workflow capture ended without verified completion")
	}
	return nil
}

func (s *Service) validateNative(ctx context.Context, a Account, env Environment, principal string, v workflow.Version, args map[string]any) (any, error) {
	if err := authorizeNative(a, env, principal, v.Spec); err != nil {
		return nil, err
	}
	if !allowedOperation(a, principal, "evidence.artifact") {
		return nil, errors.New("native validation requires evidence.artifact permission")
	}
	var cases []workflow.Validation
	if err := decode(args["cases"], &cases); err != nil {
		return nil, err
	}
	if len(cases) < 2 || len(cases) > 20 {
		return nil, errors.New("native validation requires 2..20 distinct cases")
	}
	run := ""
	seen := map[string]bool{}
	for _, c := range cases {
		canonical, err := comparisonJSON(c.Input)
		if err != nil {
			return nil, errors.New("invalid native validation input")
		}
		if seen[string(canonical)] {
			return nil, errors.New("distinct validation inputs required")
		}
		seen[string(canonical)] = true
		r, _, ok := strings.Cut(c.OutcomeEvidence, "/")
		if !ok || r == "" || run != "" && run != r {
			return nil, errors.New("native cases require one active outcome capture")
		}
		run = r
		if c.NativeOutcome != "android.battery.percent" && c.NativeOutcome != "android.battery.full" {
			return nil, errors.New("supported native_outcome projection required")
		}
		for _, ref := range v.Spec.Evidence {
			if strings.HasPrefix(ref, run+"/") {
				return nil, errors.New("validation needs a fresh capture session distinct from discovery")
			}
		}
	}
	capture, err := s.capture(a.ID, run)
	if err != nil {
		return nil, err
	}
	owner := evidence.ID()
	capture.mu.Lock()
	if capture.Android == nil || capture.TaskID != "" || capture.WorkflowOwner != "" || capture.Scope.EnvironmentID != env.ID {
		capture.mu.Unlock()
		return nil, errors.New("native validation requires an unreserved standalone Android capture")
	}
	// Supplied references must be the current, successful protected snapshot. Then
	// each case gets independent observations immediately before and after Go.
	for _, c := range cases {
		if !s.matchBatteryOutcome(a.ID, capture, c.OutcomeEvidence, c.NativeOutcome, c.Expected) {
			capture.mu.Unlock()
			return nil, errors.New("expected result does not match the current protected native UI")
		}
	}
	capture.WorkflowOwner = owner
	capture.mu.Unlock()
	defer func() { capture.mu.Lock(); capture.WorkflowOwner = ""; capture.mu.Unlock() }()
	snapshot := func() (string, error) {
		out, e := s.androidActionFor(ctx, a.ID, env, map[string]any{"run_id": run, "tool": "android_snapshot", "arguments": map[string]any{}}, false, owner)
		if e != nil {
			return "", e
		}
		return out.(map[string]any)["evidence_ref"].(string), nil
	}
	results := []workflow.Validation{}
	for _, c := range cases {
		before, e := snapshot()
		if e != nil {
			return nil, e
		}
		capture.mu.Lock()
		matches := s.matchBatteryOutcome(a.ID, capture, before, c.NativeOutcome, c.Expected)
		capture.mu.Unlock()
		if !matches {
			return nil, errors.New("native UI changed before validation execution")
		}
		refs := []string{}
		result, runErr := s.Workflows.RunApplication(ctx, v.ID, c.Input, true, []nativebroker.Operation{s.nativeOperation(a, env, run, owner, &refs)})
		after, observationErr := snapshot()
		capture.mu.Lock()
		matches = observationErr == nil && s.matchBatteryOutcome(a.ID, capture, after, c.NativeOutcome, c.Expected)
		capture.mu.Unlock()
		c.Broker = nil
		c.Native = result.Native
		c.NativeEvidence = append([]string{before}, refs...)
		c.NativeEvidence = append(c.NativeEvidence, after)
		c.Actual = result.Output
		c.Execution = result.Execution
		c.OutcomeEvidence = after
		c.Match = runErr == nil && matches && equalJSON(result.Output, c.Expected)
		c.At = time.Now().UTC()
		results = append(results, c)
		if runErr != nil || observationErr != nil || !c.Match {
			// A failed revalidation must remove promotion, never preserve an old success.
			_, saveErr := s.Workflows.RecordValidation(v.ID, c)
			return nil, errors.Join(errors.New("native execution did not match fresh UI outcome"), runErr, observationErr, saveErr)
		}
	}
	// Capture lock prevents concurrent actions during promotion; revocation's
	// canceled request is checked before each durable comparison is recorded.
	capture.mu.Lock()
	defer capture.mu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.captures[run] != capture || s.state.Captures[run].State != "running" || s.state.Accounts[a.ID].Revision != a.Revision || s.activityLocked(a.ID).blocked {
		return nil, errors.New("native validation authority or capture changed before promotion")
	}
	for _, c := range results {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		v, err = s.Workflows.RecordValidation(v.ID, c)
		if err != nil {
			return nil, err
		}
	}
	return v, nil
}
