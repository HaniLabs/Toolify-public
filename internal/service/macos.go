package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"path/filepath"
	"runtime"
	"strconv"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/appleevents"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/collector"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/cua"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

func validateMacEnvironment(env Environment) error {
	if err := validateAppleEventPolicy(env); err != nil {
		return err
	}
	if env.AppleEventPolicy != nil && !appleevents.Available() {
		return errors.New("Apple Events require a macOS cgo build")
	}
	if env.MacLogs && (env.Kind != "macos-native" || !collector.MacLogAvailable()) {
		return errors.New("macos_logs requires macos-native and a macOS service built with cgo/OSLog")
	}
	if err := validateMacPolicy(env); err != nil {
		return err
	}
	if env.Kind != "macos-native" {
		if env.MacOS != nil {
			return errors.New("macos target requires macos-native environment")
		}
		return nil
	}
	if env.MacOS == nil {
		return errors.New("macos exact bundle_id and window_title required")
	}
	if err := env.MacOS.Validate(); err != nil {
		return err
	}
	if env.Profile != "" || len(env.Origins) > 0 || len(env.Collectors) > 0 || len(env.HTTPRules) > 0 || env.HTTPProxy != nil || env.BrowserSettings != nil || env.InteractivePolicy != nil || env.DBusPolicy != nil || (len(env.NativeOperations) > 0 && env.AppleEventPolicy == nil) || env.CaptureScreenshots {
		return errors.New("macOS capture rejects browser, collector and incompatible workflow fields; each snapshot includes exact-window pixels")
	}
	return nil
}
func (s *Service) macCapabilities() map[string]any {
	return map[string]any{"configured": runtime.GOOS == "darwin" && filepath.IsAbs(s.NativeSocket), "tools": desktopTools, "runtime": "existing trusted CuaDriver 0.37.0 app-daemon socket", "scope": "one configured pre-existing bundle/window; global per-user coordinator desktop lease; no application sandbox or authenticated identity", "artifact_permission_required": true, "actions": []string{"press", "set_value"}, "tasks": true, "saved_workflows": true, "saved_workflow_policy": "desktop_policy for read-only accessibility fields, macos_policy for input/button interactive Go, or appleevent_policy for one declared read-only application API with native grants and protected UI validation", "appleevent_transport_available": appleevents.Available(), "cleanup_verification": "owner-only durable no-dispatch/closure checkpoint or original-daemon absence, plus private proxy/group absence; persisted receipt; no daemon restart or action replay", "unified_log_available": collector.MacLogAvailable(), "unified_log": "opt-in macos_logs; bounded OSLogStore snapshots, exact app process only; runtime access check required", "host_processes_available": collector.ProcessTreeAvailable(), "host_processes": "opt-in bounded app and descendant kernel inventory; no ownership, IPC or causal attribution", "runtime_probe_required": true}
}

func (s *Service) startMacCapture(request context.Context, a Account, env Environment, job string) (any, error) {
	if err := request.Err(); err != nil {
		return nil, err
	}
	if runtime.GOOS != "darwin" || !filepath.IsAbs(s.NativeSocket) || env.MacOS == nil {
		return nil, errors.New("macOS capture requires configured absolute app-daemon socket and exact native target")
	}
	run := evidence.ID()
	s.mu.Lock()
	if holder := s.leases[env.ID]; (job == "" && holder != "") || (job != "" && holder != job) || s.environmentCleanupPendingLocked(env.ID) {
		s.mu.Unlock()
		return nil, errors.New("native environment busy or cleanup unverified")
	}
	if job == "" {
		s.leases[env.ID] = run
	} else {
		j := s.state.Jobs[job]
		j.CaptureRunID = run
		s.state.Jobs[job] = j
	}
	s.state.Captures[run] = CaptureRecord{RunID: run, AccountID: a.ID, EnvironmentID: env.ID, State: "starting", Started: time.Now().UTC()}
	err := s.save()
	if err != nil {
		if job == "" {
			delete(s.leases, env.ID)
		}
		s.mu.Unlock()
		return nil, err
	}
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(s.ctx, 30*time.Minute)
	prepare, endPrepare := context.WithCancel(ctx)
	stopRequest := context.AfterFunc(request, endPrepare)
	client, err := cua.StartNativeTracked(prepare, s.CuaBinary, s.NativeSocket, "workflow-native-"+run, *env.MacOS, func(cp cua.NativeCheckpoint) error {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.recordMacCheckpointLocked(run, cp)
	})
	stopRequest()
	endPrepare()
	if err == nil {
		err = request.Err()
	}
	if err != nil {
		var cleanup error
		var uncertain *cua.NativeCleanupError
		if errors.As(err, &uncertain) {
			cleanup = uncertain
		}
		if client != nil {
			cleanup = errors.Join(cleanup, client.Close())
		}
		cancel()
		s.mu.Lock()
		if job == "" {
			delete(s.leases, env.ID)
		}
		r := s.state.Captures[run]
		r.State = "failed"
		r.Error = "macOS capture preparation failed"
		r.Ended = time.Now().UTC()
		if cleanup != nil {
			r.CleanupError = cleanup.Error()
		}
		s.state.Captures[run] = r
		saveErr := s.save()
		s.mu.Unlock()
		return nil, errors.Join(err, cleanup, saveErr)
	}
	scope := collector.Scope{RunID: run, AccountID: a.ID, EnvironmentID: env.ID, ProcessID: client.Binding.PID}
	coverage := evidence.Coverage{Collector: "cua-macos-native", Started: time.Now().UTC(), Modules: map[string]string{"native-ui": "explicit bound-window accessibility snapshots", "screenshot": "explicit exact-window PNG"}, Limitations: []string{"coordinator desktop lease does not exclude external clients or human input", "existing app is shared host state; one bundle per environment, no authenticated account or app sandbox", "accessibility and pixels are sequential; completeness flags do not prove a complete application tree", "press delivery may be unverifiable; fresh outcome observation required, no automatic retry", "no passive Apple Event, network or internal function collector; declared API calls have explicit protected records", "saved workflows require explicit UI or Apple Event policy; authentication and consequential operations are unavailable"}}
	c := &Capture{WorkflowOwner: job, ctx: ctx, cancel: cancel, MacOS: client, Scope: scope, Coverage: coverage}
	coverage.Modules[collector.MacLogModule] = "disabled"
	coverage.Modules[collector.ProcessModule] = "disabled"
	if env.HostProcesses {
		coverage.Modules[collector.ProcessModule] = "requested"
	}
	if env.AppleEventPolicy != nil {
		coverage.Modules["appleevents"] = "declared supervised API calls, at most 32 per capture; no passive IPC interception"
		coverage.Limitations = append(coverage.Limitations, "worker exit does not undo target handlers; uncertain calls are not retried and do not prove target-side quiescence")
	}
	if env.MacLogs {
		coverage.Modules[collector.MacLogModule] = "requested"
	}
	c.Coverage = coverage
	c.mu.Lock()
	s.mu.Lock()
	s.captures[run] = c
	s.captureDone[run] = make(chan struct{})
	r := s.state.Captures[run]
	r.State = "running"
	r.ProcessID = scope.ProcessID
	s.state.Captures[run] = r
	err = s.save()
	s.mu.Unlock()
	if err == nil && env.MacLogs {
		c.MacLogCollector = &collector.MacLog{Scope: scope, Store: s.Evidence, Identity: client.Binding.ProcessIdentity, Session: client.Ownership.Session}
		err = c.MacLogCollector.Start(ctx)
	}
	if err == nil && env.HostProcesses {
		c.ProcessCollector = &collector.ProcessTree{Scope: scope, Store: s.Evidence, Identity: client.Binding.ProcessIdentity}
		err = c.ProcessCollector.Start(ctx)
	}
	if err == nil {
		err = request.Err()
	}
	if err == nil {
		err = ctx.Err()
	}
	if err == nil {
		_, err = s.Evidence.Append(evidence.Event{RunID: run, AccountID: a.ID, EnvironmentID: env.ID, ProcessID: scope.ProcessID, TargetID: strconv.Itoa(client.Binding.WindowID), SessionID: client.Ownership.Session, TargetType: "macos-window", Kind: "capture.start", Data: map[string]any{"binding": client.Binding, "coverage": coverage}}, nil)
	}
	c.mu.Unlock()
	if err != nil {
		_, closeErr := s.stopCapture(a.ID, run)
		return nil, errors.Join(err, closeErr)
	}
	s.workers.Add(1)
	go func() { defer s.workers.Done(); <-ctx.Done(); s.stopCapture(a.ID, run) }()
	if c.ProcessCollector != nil {
		s.workers.Add(1)
		go func() {
			defer s.workers.Done()
			select {
			case <-ctx.Done():
				return
			case <-c.ProcessCollector.Done():
				if c.ProcessCollector.Err() != nil {
					c.cancel()
				}
			}
		}()
	}
	if c.MacLogCollector != nil {
		s.workers.Add(1)
		go func() {
			defer s.workers.Done()
			select {
			case <-ctx.Done():
				return
			case <-c.MacLogCollector.Done():
				if c.MacLogCollector.Err() != nil {
					c.cancel()
				}
			}
		}()
	}
	capabilities := s.macCapabilities()
	capabilities["saved_workflows"] = env.DesktopPolicy != nil || env.MacWorkflowPolicy != nil || env.AppleEventPolicy != nil
	capabilities["appleevents"] = env.AppleEventPolicy != nil
	return map[string]any{"run_id": run, "binding": client.Binding, "capabilities": capabilities}, nil
}

func (s *Service) macAction(ctx context.Context, account string, env Environment, args map[string]any) (any, error) {
	return s.macActionMode(ctx, account, env, args, false)
}
func (s *Service) macActionMode(ctx context.Context, account string, env Environment, args map[string]any, operator bool) (any, error) {
	return s.macActionFor(ctx, account, env, args, operator, "")
}
func (s *Service) macActionFor(ctx context.Context, account string, env Environment, args map[string]any, operator bool, owner string) (any, error) {
	run := stringArg(args, "run_id")
	c, err := s.capture(account, run)
	if err != nil {
		return nil, err
	}
	// Public controls never wait behind an in-flight saved API operation and
	// then act on its capture after it releases ownership.
	if owner == "" {
		if !c.mu.TryLock() {
			return nil, errors.New("native capture busy or reserved")
		}
	} else {
		c.mu.Lock()
	}
	defer c.mu.Unlock()
	if c.MacOS == nil || c.Scope.EnvironmentID != env.ID || c.WorkflowOwner != owner {
		return nil, errors.New("native capture unavailable or reserved")
	}
	if err = c.ctx.Err(); err != nil {
		return nil, err
	}
	name := stringArg(args, "tool")
	actor := "agent"
	if owner != "" {
		actor = "workflow"
	}
	if operator {
		actor = "operator"
	}
	if c.TaskID != "" {
		s.mu.Lock()
		task := s.state.Tasks[c.TaskID]
		s.mu.Unlock()
		if operator {
			if task.State != "paused" || stringArg(args, "task_id") != c.TaskID {
				return nil, errors.New("operator control requires this paused macOS task")
			}
		} else if task.State != "running" && !(name == "desktop_snapshot" && contains([]string{"paused", "verifying"}, task.State)) {
			return nil, errors.New("task is not running")
		}
	} else if operator {
		return nil, errors.New("operator action requires a task")
	}

	if !contains(desktopTools, name) {
		return nil, errors.New("unsupported macOS native tool")
	}
	params, ok := args["arguments"].(map[string]any)
	if !ok {
		return nil, errors.New("native arguments must be an object")
	}
	for k, v := range params {
		text, valid := v.(string)
		if name != "desktop_act" || !contains([]string{"snapshot_id", "ref", "action", "value"}, k) || !valid || len(text) > 4096 {
			return nil, errors.New("unsupported native argument; daemon/app/window are coordinator-owned")
		}
	}
	if name == "desktop_act" && (c.LastSnapshot == "" || stringArg(params, "snapshot_id") != c.LastSnapshot || !contains([]string{"press", "set_value"}, stringArg(params, "action"))) {
		return nil, errors.New("fresh native snapshot and supported action required")
	}
	limit := c.ActionLimit
	if limit == 0 {
		limit = 100
	}
	if operator {
		if c.OperatorActions >= 100 {
			return nil, errors.New("operator action budget exhausted")
		}
		c.OperatorActions++
	} else {
		if c.Actions >= limit {
			return nil, errors.New("capture action budget exhausted")
		}
		c.Actions++
	}
	action := evidence.ID()
	b := c.MacOS.Binding
	emit := func(kind string, data map[string]any, raw []byte) (evidence.Event, error) {
		v, e := s.Evidence.Append(evidence.Event{RunID: run, AccountID: account, EnvironmentID: env.ID, ProcessID: b.PID, TargetID: strconv.Itoa(b.WindowID), SessionID: c.MacOS.Ownership.Session, TargetType: "macos-window", Kind: kind, Clock: evidence.Clock{Source: "host-wall", Normalized: time.Now().UTC(), Basis: "host receipt of Cua observation; UI/pixels are sequential", UncertaintyMS: -1}, Links: []evidence.Link{{ActionID: action, Basis: "coordinator-issued Cua call; no internal application causality claim", Status: "observed"}}, Data: data}, raw)
		if e == nil {
			c.Coverage.Events++
		} else {
			c.Coverage.Dropped++
		}
		return v, e
	}
	rawArgs, _ := json.Marshal(params)
	if _, err = emit("action.start", map[string]any{"tool": name, "actor": actor, "redaction": "native arguments encrypted; may contain user text"}, rawArgs); err != nil {
		return nil, err
	}
	if c.MacLogCollector != nil {
		c.MacLogCollector.BeginAction(action)
		defer c.MacLogCollector.EndAction(action)
	}
	if c.ProcessCollector != nil {
		c.ProcessCollector.BeginAction(action)
		defer c.ProcessCollector.EndAction(action)
	}
	callCtx, cancel := context.WithCancel(ctx)
	stopCapture := context.AfterFunc(c.ctx, cancel)
	stopRequest := context.AfterFunc(callCtx, c.cancel)
	defer func() { stopRequest(); stopCapture(); cancel() }()
	c.LastSnapshot = ""
	result := map[string]any{}
	refs, images := []string{}, []string{}
	var callErr error
	if name == "desktop_snapshot" {
		snap, pixels, e := c.MacOS.Observe(callCtx)
		callErr = e
		if e == nil {
			raw, _ := json.Marshal(snap)
			hash := sha256.Sum256(raw)
			v, e := emit("desktop.ui", map[string]any{"bytes": len(raw), "sha256": hex.EncodeToString(hash[:]), "nodes": len(snap.Nodes), "truncated": snap.Truncated, "elements_complete": snap.Complete, "redaction": "native labels and values encrypted; explicit artifact grant required"}, raw)
			callErr = errors.Join(callErr, e)
			if e == nil {
				refs = append(refs, run+"/"+v.ID)
			}
			images, e = s.saveImages(c, action, "observation", pixels)
			callErr = errors.Join(callErr, e)
			c.Coverage.Events += len(images)
			if callErr == nil {
				c.LastSnapshot = snap.ID
				result = map[string]any{"snapshot_id": snap.ID, "nodes": snap.Nodes, "truncated": snap.Truncated, "elements_complete": snap.Complete}
			}
		}
	} else {
		receipt, e := c.MacOS.Act(callCtx, stringArg(params, "snapshot_id"), stringArg(params, "ref"), stringArg(params, "action"), stringArg(params, "value"))
		callErr = e
		result = map[string]any{"dispatched": receipt.Dispatched, "effect": receipt.Effect, "outcome_verified": receipt.OutcomeVerified}
	}
	public := map[string]any{"actor": actor, "tool": name, "succeeded": callErr == nil, "artifacts": refs, "images": images, "snapshot_id": c.LastSnapshot}
	if name == "desktop_act" {
		public["delivery"] = result
	}
	if callErr != nil {
		public["error"] = "native call failed; action outcome may require fresh observation"
	}
	end, saveErr := emit("action.end", public, nil)
	if callErr != nil || saveErr != nil {
		c.LastSnapshot = ""
		return nil, errors.Join(callErr, saveErr)
	}
	return map[string]any{"action_id": action, "evidence_ref": run + "/" + end.ID, "result": result, "artifacts": refs, "images": images}, nil
}

// A durable intermediate receipt lets restart finish the state transition if
// the global fence was removed before CaptureRecord could be updated.
type MacCleanupReceipt struct {
	Proof       cua.NativeCleanupProof `json:"proof"`
	EvidenceRef string                 `json:"evidence_ref"`
}

// Only the in-process adapter calls this; lifecycle assertions are never API
// input. Atomic state replacement makes the last admitted phase authoritative.
func (s *Service) recordMacCheckpointLocked(run string, cp cua.NativeCheckpoint) error {
	r, exists := s.state.Captures[run]
	if !exists || !activeCapture(r.State) || s.state.Environments[r.EnvironmentID].Kind != "macos-native" || cp.Validate() != nil || cp.Ownership.Session != "workflow-native-"+run {
		return errors.New("native checkpoint requires matching active capture")
	}
	previous, known := s.state.MacCheckpoints[run]
	if known {
		if previous.Ownership != cp.Ownership {
			return errors.New("native checkpoint ownership changed")
		}
		allowed := previous.Phase == "prepared" && (cp.Phase == "dispatch-enabled" || cp.Phase == "closed") || previous.Phase == "dispatch-enabled" && cp.Phase == "closed" || previous.Phase == "closed" && cp.Phase == "closed" && previous.NoToolsDispatched == cp.NoToolsDispatched && previous.SessionEndAcknowledged == cp.SessionEndAcknowledged
		if !allowed || previous.Phase == "prepared" && cp.SessionEndAcknowledged {
			return errors.New("native checkpoint phase regression or invalid closure")
		}
	} else if cp.Phase != "prepared" && !(cp.Phase == "closed" && cp.NoToolsDispatched) {
		return errors.New("initial native checkpoint must precede dispatch")
	}
	if owned := s.state.MacOwnership[run]; owned != nil && *owned != cp.Ownership {
		return errors.New("native checkpoint differs from recorded ownership")
	}
	staged := s.state
	staged.MacOwnership = maps.Clone(s.state.MacOwnership)
	staged.MacCheckpoints = maps.Clone(s.state.MacCheckpoints)
	o := cp.Ownership
	staged.MacOwnership[run] = &o
	staged.MacCheckpoints[run] = cp
	_, err := s.commitStateLocked(staged)
	if err == nil && s.nativeCheckpointBoundary != nil {
		s.nativeCheckpointBoundary(run, cp.Phase)
	}
	return err
}

func (s *Service) verifyMacCleanup(ctx context.Context, a Account, env Environment, r CaptureRecord) (any, error) {
	if e := verifyAppleWorkerClosed(r.AppleWorker); e != nil {
		return nil, e
	}
	if r.AppleWorker != nil {
		w := *r.AppleWorker
		w.Closed = true
		r.AppleWorker = &w
	}
	s.mu.Lock()
	owned := s.state.MacOwnership[r.RunID]
	prior, hasPrior := s.state.MacCleanupReceipts[r.RunID]
	checkpoint, hasCheckpoint := s.state.MacCheckpoints[r.RunID]
	s.mu.Unlock()
	if owned == nil {
		return nil, errors.New("native ownership unavailable; legacy cleanup cannot be verified")
	}
	var proof *cua.NativeCleanupProof
	if hasPrior {
		proof = &prior.Proof
	}
	var receipt MacCleanupReceipt
	persist := func(p cua.NativeCleanupProof) error {
		v, e := s.Evidence.Append(evidence.Event{RunID: r.RunID, AccountID: a.ID, EnvironmentID: env.ID, Kind: "capture.cleanup_observed", Data: map[string]any{"proof": p, "previous_cleanup_error": r.CleanupError, "appleevent_worker": r.AppleWorker, "task_replayed": false}}, nil)
		if e != nil {
			return e
		}
		receipt = MacCleanupReceipt{Proof: p, EvidenceRef: r.RunID + "/" + v.ID}
		s.mu.Lock()
		defer s.mu.Unlock()
		staged := s.state
		staged.MacCleanupReceipts = maps.Clone(s.state.MacCleanupReceipts)
		staged.MacCleanupReceipts[r.RunID] = receipt
		_, e = s.commitStateLocked(staged)
		return e
	}
	var err error
	if hasCheckpoint {
		if checkpoint.Ownership != *owned {
			return nil, errors.New("native checkpoint and ownership disagree")
		}
		_, err = cua.RecoverNativeCheckpointCleanup(ctx, checkpoint, proof, persist)
	} else {
		_, err = cua.ResumeNativeCleanup(ctx, *owned, proof, persist)
	}
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	r.CleanupVerification = &CleanupVerification{VerifiedAt: receipt.Proof.VerifiedAt, Method: receipt.Proof.Method, EvidenceRef: receipt.EvidenceRef}
	staged := s.state
	staged.Captures = maps.Clone(s.state.Captures)
	staged.Accounts = maps.Clone(s.state.Accounts)
	staged.Captures[r.RunID] = r
	if a.ChangePending {
		unresolved := false
		for _, other := range staged.Captures {
			if other.AccountID == a.ID && other.cleanupUnresolved() && !other.Ended.Before(a.Updated) {
				unresolved = true
			}
		}
		if !unresolved {
			if a.SessionCleanup {
				if err = s.Evidence.ForgetHandoffs(a.ID); err != nil {
					return nil, err
				}
				staged.Sessions = maps.Clone(staged.Sessions)
				delete(staged.Sessions, a.ID)
			}
			a.ChangePending = false
			a.SessionCleanup = false
			a.ChangeError = ""
			staged.Accounts[a.ID] = a
		}
	}
	_, err = s.commitStateLocked(staged)
	return r, err
}
