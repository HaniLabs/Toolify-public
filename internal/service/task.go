package service

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

// Task is an agent-owned natural-language discovery assignment, not a scripted
// action plan. The external agent chooses grounded Cua actions using the API/MCP.
type Task struct {
	EnvironmentKind  string          `json:"environment_kind,omitempty"`
	ID               string          `json:"id"`
	AccountID        string          `json:"account_id"`
	Description      string          `json:"description"`
	Expected         json.RawMessage `json:"expected"`
	MaxActions       int             `json:"max_actions"`
	State            string          `json:"state"`
	RunID            string          `json:"run_id,omitempty"`
	OutcomeEvidence  string          `json:"outcome_evidence,omitempty"`
	Reason           string          `json:"reason,omitempty"`
	RecoveryAttempts int             `json:"recovery_attempts"`
	Created          time.Time       `json:"created"`
	Updated          time.Time       `json:"updated"`
}

func (s *Service) task(ctx context.Context, a Account, env Environment, op string, args map[string]any) (any, error) {
	if op == "task.create" {
		var input struct {
			Description string          `json:"description"`
			Expected    json.RawMessage `json:"expected"`
			MaxActions  int             `json:"max_actions"`
		}
		if e := decode(args, &input); e != nil {
			return nil, e
		}
		if len(strings.TrimSpace(input.Description)) == 0 || len(input.Description) > 8192 {
			return nil, errors.New("task description must be 1..8192 bytes")
		}
		if _, err := comparisonJSON(input.Expected); err != nil || string(input.Expected) == "null" {
			return nil, errors.New("task requires an inspectable expected outcome")
		}
		if env.Kind == "linux-space" {
			if env.Space == nil {
				return nil, errors.New("Linux Space target unavailable")
			}
			if _, e := parseDesktopExpectation(input.Expected, env.Space.WindowTitle); e != nil {
				return nil, e
			}
		}
		if env.Kind == "macos-native" {
			if env.MacOS == nil {
				return nil, errors.New("macOS target unavailable")
			}
			if _, e := parseDesktopExpectation(input.Expected, env.MacOS.WindowTitle); e != nil {
				return nil, e
			}
		}
		if isAndroidKind(env.Kind) {
			if _, e := parseAndroidExpectation(input.Expected, env.AndroidPackage); e != nil {
				return nil, e
			}
		}
		if input.MaxActions == 0 {
			input.MaxActions = 100
		}
		if input.MaxActions < 1 || input.MaxActions > 1000 {
			return nil, errors.New("max_actions must be 1..1000")
		}
		t := Task{EnvironmentKind: env.Kind, ID: evidence.ID(), AccountID: a.ID, Description: input.Description, Expected: input.Expected, MaxActions: input.MaxActions, State: "queued", Created: time.Now().UTC(), Updated: time.Now().UTC()}
		s.mu.Lock()
		defer s.mu.Unlock()
		s.state.Tasks[t.ID] = t
		return t, s.save()
	}
	id := stringArg(args, "task_id")
	s.mu.Lock()
	t, ok := s.state.Tasks[id]
	s.mu.Unlock()
	if !ok || t.AccountID != a.ID {
		return nil, errors.New("task unavailable")
	}
	switch op {
	case "task.get":
		return t, nil
	case "task.start":
		s.mu.Lock()
		t = s.state.Tasks[id]
		if t.State != "queued" {
			s.mu.Unlock()
			return nil, errors.New("task must be queued")
		}
		t.State = "starting"
		t.Updated = time.Now().UTC()
		s.state.Tasks[id] = t
		e := s.save()
		s.mu.Unlock()
		if e != nil {
			return nil, e
		}
		result, e := s.startCaptureContext(ctx, a, env)
		if e != nil {
			s.mu.Lock()
			t = s.state.Tasks[id]
			if t.State != "canceled" {
				t.State = "failed"
				t.Reason = e.Error()
			}
			t.Updated = time.Now().UTC()
			s.state.Tasks[id] = t
			s.save()
			s.mu.Unlock()
			return nil, e
		}
		run := result.(map[string]any)["run_id"].(string)
		c, e := s.capture(a.ID, run)
		if e != nil {
			return nil, e
		}
		c.mu.Lock()
		c.TaskID = id
		c.ActionLimit = t.MaxActions
		c.mu.Unlock()
		s.mu.Lock()
		t = s.state.Tasks[id]
		if t.State != "starting" {
			s.mu.Unlock()
			s.stopCapture(a.ID, run)
			return nil, errors.New("task canceled during preparation")
		}
		t.RunID = run
		t.State = "running"
		t.Updated = time.Now().UTC()
		s.state.Tasks[id] = t
		record := s.state.Captures[run]
		record.TaskID = id
		s.state.Captures[run] = record
		e = s.save()
		s.mu.Unlock()
		return t, e
	case "task.operator_action":
		if !isAndroidKind(env.Kind) && env.Kind != "linux-space" && env.Kind != "macos-native" {
			return nil, errors.New("operator actions require paused native tasks")
		}
		copy := map[string]any{}
		for k, v := range args {
			copy[k] = v
		}
		copy["run_id"] = t.RunID
		if env.Kind == "macos-native" {
			return s.macActionMode(ctx, a.ID, env, copy, true)
		}
		if env.Kind == "linux-space" {
			return s.spaceActionMode(ctx, a.ID, env, copy, true)
		}
		return s.androidActionMode(ctx, a.ID, env, copy, true)
	case "task.action":
		if t.RunID == "" {
			return nil, errors.New("task has no runtime session")
		}
		copy := map[string]any{}
		for k, v := range args {
			copy[k] = v
		}
		copy["run_id"] = t.RunID
		return s.action(ctx, a.ID, env, copy)
	case "task.takeover":
		c, e := s.capture(a.ID, t.RunID)
		if e != nil {
			return nil, e
		}
		// Return control only after the current agent action has settled.
		c.mu.Lock()
		defer c.mu.Unlock()
		s.mu.Lock()
		defer s.mu.Unlock()
		t = s.state.Tasks[id]
		if t.State != "running" {
			return nil, errors.New("task must be running")
		}
		t.State = "paused"
		if a.ExpectedIdentity != "" {
			t.State = "needs-sign-in"
		}
		t.Reason = stringArg(args, "reason")
		t.Updated = time.Now().UTC()
		s.state.Tasks[id] = t
		instruction := "Use the existing Cua browser session, then call task.continue"
		if isAndroidKind(env.Kind) || env.Kind == "linux-space" || env.Kind == "macos-native" {
			instruction = "Use owner-only native controls for this same paused task, then Continue to re-observe the configured app; this does not verify sign-in"
		}
		return map[string]any{"task": t, "run_id": t.RunID, "instruction": instruction}, s.save()
	case "task.continue":
		s.mu.Lock()
		t = s.state.Tasks[id]
		if (t.State != "paused" && t.State != "needs-sign-in") || t.RecoveryAttempts >= 3 {
			s.mu.Unlock()
			return nil, errors.New("task is not resumable")
		}
		t.RecoveryAttempts++
		t.State = "verifying"
		s.state.Tasks[id] = t
		e := s.save()
		s.mu.Unlock()
		if e != nil {
			return nil, e
		}
		tool := "get_browser_state"
		params := map[string]any{"snapshot_format": "semantic_v2"}
		if env.Kind == "linux-space" || env.Kind == "macos-native" {
			tool = "desktop_snapshot"
			params = map[string]any{}
		}
		if isAndroidKind(env.Kind) {
			tool = "android_snapshot"
			params = map[string]any{}
		}
		result, e := s.action(ctx, a.ID, env, map[string]any{"run_id": t.RunID, "tool": tool, "arguments": params})
		if e == nil {
			snapshot := result.(map[string]any)["result"].(map[string]any)
			if isAndroidKind(env.Kind) {
				if snapshot["interaction_available"] != true {
					e = errors.New("configured Android app is not foreground; operator observation is diagnostic only")
				}
			} else if env.Kind != "linux-space" && env.Kind != "macos-native" {
				page, _ := snapshot["page"].(map[string]any)
				u, parseErr := url.Parse(stringArg(page, "url"))
				if parseErr != nil || !contains(env.Origins, u.Scheme+"://"+u.Host) {
					e = errors.New("browser is outside the task's configured origins")
				}
			}
		}
		if e == nil && a.ExpectedIdentity != "" {
			_, e = s.handoff(ctx, a, env, t.RunID)
		}
		s.mu.Lock()
		current := s.state.Tasks[id]
		if current.State != "verifying" {
			s.mu.Unlock()
			return nil, errors.New("task state changed while verifying")
		}
		if e != nil {
			current.State = "paused"
			if a.ExpectedIdentity != "" {
				current.State = "needs-sign-in"
			}
			if current.RecoveryAttempts >= 3 {
				current.State = "failed"
			}
			current.Reason = e.Error()
		} else {
			current.State = "running"
			current.Reason = ""
		}
		current.Updated = time.Now().UTC()
		s.state.Tasks[id] = current
		saveErr := s.save()
		s.mu.Unlock()
		if current.State == "failed" {
			s.stopCapture(a.ID, current.RunID)
		}
		if e != nil {
			return current, e
		}
		return current, saveErr
	case "task.complete":
		ref := stringArg(args, "outcome_evidence")
		run := t.RunID
		if e := s.prepareTaskCompletion(t, ref); e != nil {
			return nil, e
		}
		var e error
		_, e = s.stopCapture(a.ID, run)
		s.mu.Lock()
		defer s.mu.Unlock()
		current := s.state.Tasks[id]
		if current.State != "completing" {
			return nil, errors.New("task completion was canceled")
		}
		current.State = "completed"
		current.OutcomeEvidence = ref
		if e != nil {
			current.State = "failed"
			current.Reason = e.Error()
		}
		current.Updated = time.Now().UTC()
		s.state.Tasks[id] = current
		if saveErr := s.save(); saveErr != nil {
			return nil, saveErr
		}
		return current, e
	case "task.cancel":
		s.mu.Lock()
		t = s.state.Tasks[id]
		if t.State == "completed" || t.State == "failed" {
			s.mu.Unlock()
			return t, nil
		}
		t.State = "canceled"
		t.Updated = time.Now().UTC()
		s.state.Tasks[id] = t
		e := s.save()
		s.mu.Unlock()
		if t.RunID != "" {
			// A cancellation watcher may already own stopCapture. Wait for
			// its completion too, rather than returning while native RPCs drain.
			s.mu.Lock()
			c := s.captures[t.RunID]
			done := s.captureDone[t.RunID]
			s.mu.Unlock()
			if c != nil && c.Scope.AccountID == a.ID {
				c.cancel()
				s.stopCapture(a.ID, t.RunID)
			}
			if done != nil {
				select {
				case <-done:
				case <-ctx.Done():
					return t, errors.Join(e, ctx.Err())
				}
			}
		}
		return t, e
	}
	return nil, errors.New("unsupported task operation")
}
func (s *Service) findEvent(account, run, id string) (evidence.Event, bool) {
	event, found, err := s.Evidence.Find(account, run, id)
	// Callers require a positive protected observation. Storage errors refuse
	// that proof rather than masquerading as a valid outcome.
	return event, found && err == nil
}

// Serialize the final evidence check with action execution so stale snapshots
// cannot complete a task after another action changed the application.
func (s *Service) prepareTaskCompletion(t Task, ref string) error {
	c, e := s.capture(t.AccountID, t.RunID)
	if e != nil {
		return e
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	run, eventID, ok := strings.Cut(ref, "/")
	if !ok || run != t.RunID {
		return errors.New("outcome must reference this task's capture")
	}
	event, found := s.findEvent(t.AccountID, run, eventID)
	valid := found && event.Kind == "action.end"
	if c.MacOS != nil {
		valid = valid && s.macOutcome(t, c, event)
	} else if c.Desktop != nil {
		valid = valid && s.desktopOutcome(t, c, event)
	} else if c.Android != nil {
		valid = valid && s.androidOutcome(t, c, event)
	} else {
		s.mu.Lock()
		env := s.state.Environments[c.Scope.EnvironmentID]
		s.mu.Unlock()
		valid = valid && c.LastSnapshot == ref && s.matchInteractiveOutcome(t.AccountID, env, c, ref, t.Expected)
	}
	if !valid {
		return errors.New("expected task outcome is not established by a successful Cua snapshot")
	}
	later, readErr := s.Evidence.Search(t.AccountID, evidence.Query{RunID: run, After: event.Sequence, Kind: "action.start", Limit: 1})
	if readErr != nil {
		return readErr
	}
	if len(later) != 0 {
		return errors.New("outcome snapshot is stale; observe the task again")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	current := s.state.Tasks[t.ID]
	if current.State != "running" {
		return errors.New("task must be running")
	}
	current.State = "completing"
	s.state.Tasks[t.ID] = current
	return s.save()
}
