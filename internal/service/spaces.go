package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/collector"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/spaces"
)

var desktopTools = []string{"desktop_snapshot", "desktop_act"}

func validateSpaceEnvironment(env Environment) error {
	if err := validateDesktopPolicy(env); err != nil {
		return err
	}
	if env.Kind != "linux-space" {
		if env.Space != nil || env.LinuxDBus {
			return errors.New("space and linux_dbus require linux-space environment")
		}
		return nil
	}
	if env.Space == nil {
		return errors.New("space target required")
	}
	if err := env.Space.Validate(); err != nil {
		return err
	}
	if env.Profile != "" || len(env.Origins) > 0 || len(env.Collectors) > 0 || len(env.HTTPRules) > 0 || env.BrowserSettings != nil || env.InteractivePolicy != nil || (len(env.NativeOperations) > 0 && env.DBusPolicy == nil) || env.HTTPProxy != nil || env.CaptureScreenshots || env.HostProcesses {
		return errors.New("Linux Space rejects browser fields and undeclared native operations")
	}
	return nil
}
func (s *Service) startSpaceCapture(request context.Context, a Account, env Environment, job string) (any, error) {
	if err := request.Err(); err != nil {
		return nil, err
	}
	run := evidence.ID()
	s.mu.Lock()
	if holder := s.leases[env.ID]; (job == "" && holder != "") || (job != "" && holder != job) || s.environmentCleanupPendingLocked(env.ID) {
		s.mu.Unlock()
		return nil, errors.New("Linux Space environment busy or cleanup unverified")
	}
	for _, r := range s.state.Captures {
		if r.EnvironmentID == env.ID && activeCapture(r.State) {
			s.mu.Unlock()
			return nil, errors.New("prior Linux capture is active")
		}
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
	prepare, stop := context.WithCancel(ctx)
	stopRequest := context.AfterFunc(request, stop)
	client, err := spaces.StartTracked(prepare, s.Spaces, *env.Space, func(ownership *spaces.Ownership) error {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.state.SpaceOwnership[run] = ownership
		return s.save()
	})
	stopRequest()
	stop()
	if err == nil {
		err = request.Err()
	}
	if err != nil {
		var cleanup error
		var uncertain *spaces.CleanupError
		if errors.As(err, &uncertain) {
			cleanup = uncertain
		}
		if client != nil {
			cleanup = client.Close()
		}
		cancel()
		s.mu.Lock()
		if job == "" {
			delete(s.leases, env.ID)
		}
		r := s.state.Captures[run]
		r.State = "failed"
		r.Error = "Linux Space preparation failed"
		r.Ended = time.Now().UTC()
		if cleanup != nil {
			r.CleanupError = cleanup.Error()
		}
		s.state.Captures[run] = r
		saveErr := s.save()
		s.mu.Unlock()
		return nil, errors.Join(err, cleanup, saveErr)
	}
	scope := collector.Scope{RunID: run, AccountID: a.ID, EnvironmentID: env.ID, ProcessID: client.Binding.ProcessID}
	coverage := evidence.Coverage{Collector: "cua-spaces-linux", Started: time.Now().UTC(), Modules: map[string]string{"native-ui": "explicit bound-window accessibility snapshots", "screenshot": "explicit full-Space screenshots"}, Limitations: []string{"exclusive coordinator lease for one configured local Space; external clients/humans can still act", "one exact pre-existing window bound to Linux boot and process birth; app and VM preserved on close", "snapshot and screenshot are sequential observations, not an atomic frame", "full-Space pixels may include other windows; explicit artifact grant required", "no network or native function/process-stream collector; session D-Bus requires explicit opt-in", "read-only declared accessibility fields via interactive Go or an owner-declared string-to-JSON D-Bus method via application-api Go; no authenticated identity verification", "guest clock mapping and display-to-process causality unmeasured"}}
	coverage.Modules["linux-dbus"] = "disabled"
	if env.LinuxDBus {
		coverage.Modules["linux-dbus"] = "requested"
	}
	c := &Capture{WorkflowOwner: job, ctx: ctx, cancel: cancel, Desktop: client, Scope: scope, Coverage: coverage}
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
	if err == nil {
		_, err = s.Evidence.Append(evidence.Event{RunID: run, AccountID: a.ID, EnvironmentID: env.ID, ProcessID: scope.ProcessID, TargetID: client.Binding.WindowID, SessionID: client.Binding.BootID, TargetType: "linux-space", Kind: "capture.start", Data: map[string]any{"binding": client.Binding, "coverage": coverage}}, nil)
	}
	if err == nil && env.LinuxDBus {
		c.DBusCollector = &collector.LinuxDBus{Scope: scope, Store: s.Evidence, Config: s.Spaces, Target: *env.Space, Binding: client.Binding, OnOwnership: func(observer *spaces.Ownership) error {
			s.mu.Lock()
			defer s.mu.Unlock()
			owned := s.state.SpaceOwnership[run]
			if owned == nil || len(owned.Observers) >= 4 || owned.Target != observer.Target || owned.Home != observer.Home || owned.StateDir != observer.StateDir || owned.Binary != observer.Binary {
				return errors.New("matching Linux capture ownership required")
			}
			owned.Observers = append(owned.Observers, spaces.ObserverOwnership{PID: observer.PID, Identity: observer.Identity, ProcessGroup: observer.ProcessGroup})
			return s.save()
		}}
		startup, cancelStartup := context.WithCancel(ctx)
		stopStartup := context.AfterFunc(request, cancelStartup)
		err = c.DBusCollector.Start(startup)
		stopStartup()
		cancelStartup()
	}
	c.mu.Unlock()
	if err != nil {
		_, closeErr := s.stopCapture(a.ID, run)
		return nil, errors.Join(err, closeErr)
	}
	if c.DBusCollector != nil {
		s.workers.Add(1)
		go func() {
			defer s.workers.Done()
			select {
			case <-c.DBusCollector.Done():
				c.cancel()
			case <-ctx.Done():
			}
		}()
	}
	s.workers.Add(1)
	go func() { defer s.workers.Done(); <-ctx.Done(); s.stopCapture(a.ID, run) }()
	return map[string]any{"run_id": run, "binding": client.Binding, "capabilities": map[string]any{"tools": desktopTools, "linux_dbus": env.LinuxDBus, "artifact_permission_required": true, "saved_workflows": env.DesktopPolicy != nil || env.DBusPolicy != nil, "tasks": true, "close": "release MCP connection and Space lease; preserve app and VM"}}, nil
}
func (s *Service) spaceAction(ctx context.Context, account string, env Environment, args map[string]any) (any, error) {
	return s.spaceActionMode(ctx, account, env, args, false)
}
func (s *Service) spaceActionMode(ctx context.Context, account string, env Environment, args map[string]any, operator bool) (any, error) {
	return s.spaceActionFor(ctx, account, env, args, operator, "")
}
func (s *Service) spaceActionFor(ctx context.Context, account string, env Environment, args map[string]any, operator bool, owner string) (any, error) {
	run := stringArg(args, "run_id")
	c, err := s.capture(account, run)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.Desktop == nil || c.WorkflowOwner != owner || c.Scope.EnvironmentID != env.ID {
		return nil, errors.New("Linux capture unavailable or reserved")
	}
	if err = c.ctx.Err(); err != nil {
		return nil, err
	}
	name := stringArg(args, "tool")
	actor := "agent"
	if operator {
		actor = "operator"
	}
	if c.TaskID != "" {
		s.mu.Lock()
		task := s.state.Tasks[c.TaskID]
		s.mu.Unlock()
		if operator {
			if task.State != "paused" || stringArg(args, "task_id") != c.TaskID {
				return nil, errors.New("operator control requires this paused Linux task")
			}
		} else if task.State != "running" && !(name == "desktop_snapshot" && contains([]string{"paused", "verifying"}, task.State)) {
			return nil, errors.New("task is not running")
		}
	} else if operator {
		return nil, errors.New("operator action requires a task")
	}

	if !contains(desktopTools, name) {
		return nil, errors.New("unsupported Linux desktop tool")
	}
	params, _ := args["arguments"].(map[string]any)
	if params == nil {
		params = map[string]any{}
	}
	allowed := map[string]bool{}
	if name == "desktop_act" {
		for _, k := range []string{"snapshot_id", "ref", "action", "value"} {
			allowed[k] = true
		}
	}
	for k, v := range params {
		text, ok := v.(string)
		if !allowed[k] || !ok || len(text) > 4096 {
			return nil, errors.New("unsupported desktop arguments; Space/window binding is coordinator-owned")
		}
	}
	if name == "desktop_act" {
		if stringArg(params, "snapshot_id") == "" || stringArg(params, "snapshot_id") != c.LastSnapshot {
			return nil, errors.New("fresh native snapshot required")
		}
		if !contains([]string{"press", "focus", "set_value"}, stringArg(params, "action")) {
			return nil, errors.New("unsupported native action")
		}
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
	binding := c.Desktop.Binding
	event := func(kind string, data map[string]any, raw []byte) (evidence.Event, error) {
		v, e := s.Evidence.Append(evidence.Event{RunID: run, AccountID: account, EnvironmentID: env.ID, ProcessID: binding.ProcessID, TargetID: binding.WindowID, SessionID: binding.BootID, TargetType: "linux-space", Kind: kind, Clock: evidence.Clock{Source: "host-wall", Normalized: time.Now().UTC(), Basis: "host receipt of Cua result; guest clock offset unknown", UncertaintyMS: -1}, Links: []evidence.Link{{ActionID: action, Basis: "coordinator-issued Cua operation; no causal application trace", Status: "observed"}}, Data: data}, raw)
		if e == nil {
			c.Coverage.Events++
		} else {
			c.Coverage.Dropped++
		}
		return v, e
	}
	rawArgs, _ := json.Marshal(params)
	if _, err = event("action.start", map[string]any{"tool": name, "actor": actor, "redaction": "native arguments encrypted; may contain user text"}, rawArgs); err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, c.cancel)
	defer stop()
	c.LastSnapshot = ""
	result := map[string]any{}
	refs := []string{}
	images := []string{}
	var callErr error
	if c.DBusCollector != nil {
		c.DBusCollector.BeginAction(action)
		defer c.DBusCollector.EndAction(action)
	}
	if name == "desktop_snapshot" {
		snap, pixels, e := c.Desktop.Observe(ctx)
		callErr = e
		if e == nil {
			raw, _ := json.Marshal(snap)
			sum := sha256.Sum256(raw)
			ev, e := event("desktop.ui", map[string]any{"bytes": len(raw), "sha256": hex.EncodeToString(sum[:]), "nodes": len(snap.Nodes), "redaction": "native names and values encrypted; explicit artifact grant required"}, raw)
			callErr = errors.Join(callErr, e)
			if e == nil {
				refs = append(refs, run+"/"+ev.ID)
			}
			images, e = s.saveImages(c, action, "observation", pixels)
			callErr = errors.Join(callErr, e)
			c.Coverage.Events += len(images)
			if callErr == nil {
				c.LastSnapshot = snap.ID
				result = map[string]any{"snapshot_id": snap.ID, "nodes": snap.Nodes, "truncated": snap.Truncated}
			}
		}
	} else {
		callErr = c.Desktop.Act(ctx, stringArg(params, "snapshot_id"), stringArg(params, "ref"), stringArg(params, "action"), stringArg(params, "value"))
		result["applied"] = callErr == nil
	}
	public := map[string]any{"actor": actor, "tool": name, "succeeded": callErr == nil, "artifacts": refs, "images": images, "snapshot_id": c.LastSnapshot}
	if callErr != nil {
		public["error"] = "native observation/action failed; mutation outcome may require fresh observation"
	}
	end, saveErr := event("action.end", public, nil)
	if callErr != nil || saveErr != nil {
		c.LastSnapshot = ""
		return nil, errors.Join(callErr, saveErr)
	}
	return map[string]any{"action_id": action, "evidence_ref": fmt.Sprintf("%s/%s", run, end.ID), "result": result, "artifacts": refs, "images": images}, nil
}
