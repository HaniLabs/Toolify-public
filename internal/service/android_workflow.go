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

type androidWorkflowBinding struct {
	Proxy   string `json:"http_proxy,omitempty"`
	APK     string `json:"apk_sha256,omitempty"`
	Serial  string `json:"serial"`
	Boot    string `json:"boot_id"`
	Package string `json:"package"`
}

func (s *Service) androidWorkflowTree(account, run string, env Environment, binding androidWorkflowBinding, end evidence.Event, maxAge time.Duration) (androidWorkflowView, error) {
	var view androidWorkflowView
	bad := errors.New("protected bound Android workflow observation unavailable")
	age := time.Since(end.Received)
	if binding.Serial == "" || binding.Boot == "" || binding.Package != env.AndroidPackage || binding.APK != env.AndroidAPKSHA256 || binding.Proxy != env.AndroidHTTPProxy.Binding() || end.AccountID != account || end.RunID != run || end.EnvironmentID != env.ID || end.Kind != "action.end" || end.TargetType != env.Kind || end.TargetID != binding.Serial || end.SessionID != binding.Boot || end.Data["tool"] != "android_snapshot" || end.Data["succeeded"] != true || age < 0 || age > maxAge {
		return view, bad
	}
	var result struct {
		ID        string                      `json:"snapshot_id"`
		Available bool                        `json:"interaction_available"`
		Size      struct{ Width, Height int } `json:"size"`
		Scope     androidWorkflowBinding      `json:"scope"`
	}
	if decode(end.Data["result"], &result) != nil || !result.Available || result.ID == "" || result.Scope != binding {
		return view, bad
	}
	var refs []string
	if decode(end.Data["artifacts"], &refs) != nil || len(refs) != 1 {
		return view, bad
	}
	r, id, ok := strings.Cut(refs[0], "/")
	if !ok || r != run {
		return view, bad
	}
	ui, found := s.findEvent(account, run, id)
	if !found || ui.Kind != "android.ui" || ui.Artifact == "" || ui.EnvironmentID != env.ID || ui.TargetID != binding.Serial || ui.TargetType != env.Kind || ui.SessionID != binding.Boot || ui.Sequence >= end.Sequence || len(ui.Links) != 1 || len(end.Links) != 1 || ui.Links[0].ActionID == "" || ui.Links[0].ActionID != end.Links[0].ActionID {
		return view, bad
	}
	raw, e := s.Evidence.Raw(account, run, ui.Artifact)
	if e != nil {
		return view, bad
	}
	return parseAndroidWorkflowView(raw, androidWorkflowView{ID: result.ID, Serial: binding.Serial, Boot: binding.Boot, Package: binding.Package, Width: result.Size.Width, Height: result.Size.Height})
}
func (s *Service) storedAndroidWorkflowOutcome(a Account, env Environment, ref string, created time.Time) (json.RawMessage, androidWorkflowBinding, error) {
	var binding androidWorkflowBinding
	bad := errors.New("fresh completed protected Android JSON outcome required")
	run, id, ok := strings.Cut(ref, "/")
	if !ok {
		return nil, binding, bad
	}
	record, e := s.captureRecord(a.ID, run)
	if e != nil || record.EnvironmentID != env.ID || record.State != "completed" || record.cleanupUnresolved() || record.Started.Before(created) {
		return nil, binding, bad
	}
	starts, readErr := s.Evidence.Search(a.ID, evidence.Query{RunID: run, Kind: "capture.start", Limit: 2})
	if readErr != nil || len(starts) != 1 || starts[0].EnvironmentID != env.ID {
		return nil, binding, bad
	}
	rawBinding := starts[0].Data["binding"]
	if env.Kind == "android-remote" {
		// Public session identifiers are deliberately redacted. Never weaken
		// ownership checks to accept that redaction as proof of a session.
		raw, err := s.Evidence.Raw(a.ID, run, starts[0].Artifact)
		if err != nil || json.Unmarshal(raw, &rawBinding) != nil {
			return nil, binding, bad
		}
	}
	if decode(rawBinding, &binding) != nil || binding.Package != env.AndroidPackage || binding.APK != env.AndroidAPKSHA256 || binding.Proxy != env.AndroidHTTPProxy.Binding() || env.Kind == "android-usb" && binding.Serial != env.AndroidUSBSerial {
		return nil, binding, bad
	}
	if raw, ok := rawBinding.(map[string]any); !ok || !s.remoteAndroidBinding(env, run, raw) {
		return nil, binding, bad
	}
	end, found := s.findEvent(a.ID, run, id)
	later, laterErr := s.Evidence.Search(a.ID, evidence.Query{RunID: run, After: end.Sequence, Kind: "action.start", Limit: 1})
	if !found || laterErr != nil || end.Received.Before(record.Started) || end.Received.After(record.Ended) || len(later) != 0 {
		return nil, binding, bad
	}
	view, e := s.androidWorkflowTree(a.ID, run, env, binding, end, 15*time.Minute)
	if e != nil {
		return nil, binding, e
	}
	p := env.AndroidWorkflowPolicy
	if e = androidWorkflowControls(*p, view); e != nil {
		return nil, binding, e
	}
	result, e := projectAndroidWorkflowJSON(*p, view)
	return result, binding, e
}
func (s *Service) androidWorkflowDiscovery(a Account, env Environment, spec workflow.Spec) error {
	for _, ref := range spec.Evidence {
		if _, _, e := s.storedAndroidWorkflowOutcome(a, env, ref, time.Time{}); e == nil {
			return nil
		}
	}
	return errors.New("completed protected same-environment Android JSON discovery outcome required")
}
func (s *Service) androidWorkflowSnapshot(ctx context.Context, a Account, env Environment, run, owner string, refs *[]string) (androidWorkflowView, error) {
	var view androidWorkflowView
	out, e := s.androidActionFor(ctx, a.ID, env, map[string]any{"run_id": run, "tool": "android_snapshot", "arguments": map[string]any{}}, false, owner)
	if e != nil {
		return view, e
	}
	ref := out.(map[string]any)["evidence_ref"].(string)
	*refs = append(*refs, ref)
	c, e := s.capture(a.ID, run)
	if e != nil {
		return view, e
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	_, id, _ := strings.Cut(ref, "/")
	end, found := s.findEvent(a.ID, run, id)
	var binding androidWorkflowBinding
	if !found || c.Android == nil || c.WorkflowOwner != owner || c.LastSnapshot != ref || decode(c.Android.Binding, &binding) != nil {
		return view, errors.New("reserved current Android observation required")
	}
	return s.androidWorkflowTree(a.ID, run, env, binding, end, 30*time.Second)
}
func (s *Service) androidWorkflowOperation(a Account, env Environment, run, owner string, refs *[]string, last *json.RawMessage) nativebroker.Operation {
	p := *env.AndroidWorkflowPolicy
	return nativebroker.Operation{ID: p.Operation, ReadOnly: true, MaxCalls: p.MaxCalls, Handle: func(ctx context.Context, args json.RawMessage) (json.RawMessage, error) {
		value, e := androidWorkflowArgument(p, args)
		if e != nil {
			return nil, e
		}
		snapshot := func() (androidWorkflowView, error) { return s.androidWorkflowSnapshot(ctx, a, env, run, owner, refs) }
		action := func(view androidWorkflowView, selector AndroidSelector, tool string, extra map[string]any) error {
			n, e := androidSelectedNode(view, selector)
			if e != nil {
				return e
			}
			params := map[string]any{"snapshot_id": view.ID, "ref": n["workflow-ref"]}
			for k, v := range extra {
				params[k] = v
			}
			out, e := s.androidActionFor(ctx, a.ID, env, map[string]any{"run_id": run, "tool": tool, "arguments": params}, false, owner)
			if e == nil {
				*refs = append(*refs, out.(map[string]any)["evidence_ref"].(string))
			}
			return e
		}
		view, e := snapshot()
		if e != nil {
			return nil, e
		}
		if e = androidWorkflowControls(p, view); e != nil {
			return nil, e
		}
		if e = action(view, p.Reset, "android_tap", nil); e != nil {
			return nil, e
		}
		view, e = snapshot()
		if e != nil {
			return nil, e
		}
		input, e := androidSelectedNode(view, p.Input)
		if e != nil || input["text"] != "" {
			return nil, errors.New("declared reset did not produce an empty Android input; not retried")
		}
		if e = androidWorkflowPendingResult(p, view, value); e != nil {
			return nil, e
		}
		// Tapping the observed empty field obtains focus without guessing a caret.
		if e = action(view, p.Input, "android_tap", nil); e != nil {
			return nil, e
		}
		view, e = snapshot()
		if e != nil {
			return nil, e
		}
		input, e = androidSelectedNode(view, p.Input)
		if e != nil || input["text"] != "" || input["focused"] != "true" {
			return nil, errors.New("Android input is not empty and focused; typing refused")
		}
		if value != "" {
			if e = action(view, p.Input, "android_type", map[string]any{"text": value}); e != nil {
				return nil, e
			}
			view, e = snapshot()
			if e != nil {
				return nil, e
			}
		}
		input, e = androidSelectedNode(view, p.Input)
		if e != nil || input["text"] != value || input["focused"] != "true" {
			return nil, errors.New("Android typed value differs from requested input; submit refused")
		}
		if e = androidWorkflowPendingResult(p, view, value); e != nil {
			return nil, e
		}
		if e = action(view, p.Submit, "android_tap", nil); e != nil {
			return nil, e
		}
		for attempt := 0; attempt < 5; attempt++ {
			view, e = snapshot()
			if e != nil {
				return nil, e
			}
			result, e := projectAndroidWorkflowJSON(p, view)
			if e == nil && androidWorkflowEcho(p, result, value) {
				*last = append(json.RawMessage(nil), result...)
				return result, nil
			}
			if attempt < 4 {
				timer := time.NewTimer(100 * time.Millisecond)
				select {
				case <-ctx.Done():
					timer.Stop()
					return nil, ctx.Err()
				case <-timer.C:
				}
			}
		}
		return nil, errors.New("Android result did not reflect the requested argument; submission not retried")
	}}
}
func (s *Service) runAndroidWorkflowVersion(ctx context.Context, a Account, env Environment, run, owner string, v workflow.Version, input json.RawMessage, validation bool) (workflow.Result, error) {
	refs := []string{}
	var last json.RawMessage
	result, e := s.Workflows.RunInteractive(ctx, v.ID, input, validation, []nativebroker.Operation{s.androidWorkflowOperation(a, env, run, owner, &refs, &last)})
	if e == nil && (len(last) == 0 || !sameDBusJSON(last, result.Output)) {
		e = errors.New("Go output differs from the observed Android operation result")
	}
	if e == nil {
		view, err := s.androidWorkflowSnapshot(ctx, a, env, run, owner, &refs)
		e = err
		if e == nil {
			actual, err := projectAndroidWorkflowJSON(*env.AndroidWorkflowPolicy, view)
			e = err
			if e == nil && !sameDBusJSON(actual, result.Output) {
				e = errors.New("Go output differs from independent fresh Android outcome")
			}
		}
	}
	result.InteractiveEvidence = refs
	return result, e
}
func (s *Service) runAndroidWorkflowJob(ctx context.Context, a Account, env Environment, j Job, v workflow.Version) (result workflow.Result, err error) {
	if err = authorizeAndroidWorkflow(a, env, j.Principal, v.Spec); err != nil {
		return
	}
	started, e := s.startAndroidCaptureFor(ctx, a, env, j.ID)
	if e != nil {
		return result, e
	}
	run := started.(map[string]any)["run_id"].(string)
	defer func() { err = errors.Join(err, s.finishOwnedWorkflowCapture(a.ID, run)) }()
	// Launch once; no reset, typing or submission is repeated after failure.
	if _, err = s.androidActionFor(ctx, a.ID, env, map[string]any{"run_id": run, "tool": "android_launch", "arguments": map[string]any{}}, false, j.ID); err != nil {
		return
	}
	return s.runAndroidWorkflowVersion(ctx, a, env, run, j.ID, v, j.Input, false)
}

func (s *Service) validateAndroidWorkflow(ctx context.Context, a Account, env Environment, principal string, v workflow.Version, args map[string]any) (out any, err error) {
	if err = authorizeAndroidWorkflow(a, env, principal, v.Spec); err != nil {
		return nil, err
	}
	if !allowedOperation(a, principal, "evidence.artifact") {
		return nil, errors.New("Android validation requires evidence.artifact permission")
	}
	var cases []workflow.Validation
	if decode(args["cases"], &cases) != nil || len(cases) < 2 || len(cases) > 20 {
		return nil, errors.New("Android validation requires 2..20 distinct cases")
	}
	seen := map[string]bool{}
	observedRuns := map[string]bool{}
	bindings := make([]androidWorkflowBinding, len(cases))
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
		actual, binding, e := s.storedAndroidWorkflowOutcome(a, env, test.OutcomeEvidence, v.Created)
		if e != nil || !sameDBusJSON(actual, test.Expected) {
			return nil, errors.New("expected result differs from fresh protected Android JSON outcome")
		}
		bindings[i] = binding
	}
	records := []workflow.Validation{}
	runs := []string{}
	for i, test := range cases {
		record, run, caseErr := s.validateAndroidWorkflowCase(ctx, a, env, v, test, bindings[i])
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
		return nil, errors.New("Android validation authority changed before promotion")
	}
	for _, run := range runs {
		if r := s.state.Captures[run]; r.State != "completed" || r.cleanupUnresolved() {
			return nil, errors.New("Android validation cleanup changed before promotion")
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
// persists. USB validation requires the same device boot; owned emulator runs
// may cold boot the same environment AVD between independent captures.
func (s *Service) validateAndroidWorkflowCase(ctx context.Context, a Account, env Environment, v workflow.Version, test workflow.Validation, prior androidWorkflowBinding) (record workflow.Validation, run string, err error) {
	owner := evidence.ID()
	started, e := s.startAndroidCaptureOwned(ctx, a, env, "", owner)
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
	c.mu.Lock()
	var binding androidWorkflowBinding
	var bindingErr error
	if c.Android == nil {
		bindingErr = errors.New("Android capture binding unavailable")
	} else {
		bindingErr = decode(c.Android.Binding, &binding)
	}
	c.mu.Unlock()
	if bindingErr != nil || binding.Serial == "" || binding.Boot == "" || binding.Package != env.AndroidPackage || binding.APK != env.AndroidAPKSHA256 || binding.Proxy != env.AndroidHTTPProxy.Binding() || (env.Kind == "android-usb" || env.Kind == "android-remote") && prior != binding {
		return record, run, errors.New("Android device boot/package changed since validation observation")
	}
	if _, e = s.androidActionFor(ctx, a.ID, env, map[string]any{"run_id": run, "tool": "android_launch", "arguments": map[string]any{}}, false, owner); e != nil {
		return record, run, e
	}
	result, runErr := s.runAndroidWorkflowVersion(ctx, a, env, run, owner, v, test.Input, true)
	record = workflow.Validation{Input: test.Input, Expected: test.Expected, Actual: result.Output, OutcomeEvidence: test.OutcomeEvidence, Interactive: result.Interactive, InteractiveEvidence: result.InteractiveEvidence, Execution: result.Execution, At: time.Now().UTC(), Match: runErr == nil && sameDBusJSON(result.Output, test.Expected)}
	if !record.Match {
		return record, run, errors.Join(errors.New("Android Go result failed protected UI comparison"), runErr)
	}
	return record, run, nil
}
