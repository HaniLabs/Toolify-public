package service

import (
	"context"
	"errors"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

// Called only after the saved Go process and all broker callbacks have joined.
// The run lease keeps this exact browser exclusive while the owner signs in.
func (s *Service) retainInteractiveRecovery(ctx context.Context, a Account, env Environment, j Job, run string) error {
	if _, err := s.actionFor(ctx, a.ID, env, map[string]any{"run_id": run, "tool": "browser_navigate", "arguments": map[string]any{"url": a.SignInURL}}, j.ID); err != nil {
		return err
	}
	c, err := s.capture(a.ID, run)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	current := s.state.Jobs[j.ID]
	if ctx.Err() != nil || current.State != "running" || s.state.Accounts[a.ID].Revision != a.Revision || s.activityLocked(a.ID).blocked || s.captures[run] != c || s.state.Captures[run].State != "running" || c.ctx.Err() != nil || s.leases[env.ID] != j.ID {
		return errors.New("interactive authority or runtime changed before recovery")
	}
	old := current
	current.CaptureRunID = run
	current.InteractiveRecovery = true
	s.state.Jobs[j.ID] = current
	s.leases[env.ID] = run
	c.RecoveryJobID = j.ID
	if err = s.save(); err != nil {
		s.state.Jobs[j.ID] = old
		s.leases[env.ID] = j.ID
		c.RecoveryJobID = ""
		return err
	}
	_, err = s.Evidence.Append(evidence.Event{RunID: run, AccountID: a.ID, EnvironmentID: env.ID, Kind: "interactive.recovery", Data: map[string]any{"job_id": j.ID, "state": "awaiting-owner", "identity": "unverified", "resume": "same read-only job and browser; Go restarts from entry point"}}, nil)
	if err != nil {
		s.state.Jobs[j.ID] = old
		s.leases[env.ID] = j.ID
		c.RecoveryJobID = ""
		s.save()
	}
	return err
}

// Caller serializes recovery requests with recoveryMu. No capture mutex is held
// during identity I/O; the resumed runner verifies identity again before actions.
func (s *Service) recoverInteractiveJob(ctx context.Context, a Account, env Environment, j Job, v workflow.Version, op string) (any, error) {
	if !v.Spec.RequiresAuth || !j.InteractiveRecovery || j.State != "needs-sign-in" || j.RecoveryAttempts >= 3 {
		return nil, errors.New("interactive job has no resumable sign-in session")
	}
	if _, err := authorizedWorkflowRules(a, env, j.Principal, v.Spec); err != nil {
		return nil, err
	}
	s.mu.Lock()
	done := s.jobDone[j.ID]
	s.mu.Unlock()
	if done != nil {
		select {
		case <-done:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	c, err := s.capture(a.ID, j.CaptureRunID)
	if err != nil {
		return nil, errors.New("original interactive recovery browser unavailable")
	}
	c.mu.Lock()
	bound := c.RecoveryJobID == j.ID && c.WorkflowOwner == j.ID && c.ctx.Err() == nil
	c.mu.Unlock()
	if !bound {
		return nil, errors.New("interactive recovery ownership unavailable")
	}
	if op == "job.takeover" {
		return map[string]any{"run_id": j.CaptureRunID, "state": "needs-sign-in", "instruction": "Complete sign-in in this same Cua browser using owner controls, then call job.continue", "same_browser": true}, nil
	}
	s.mu.Lock()
	current := s.state.Jobs[j.ID]
	if current.State != "needs-sign-in" || s.state.Accounts[a.ID].Revision != a.Revision || s.activityLocked(a.ID).blocked {
		s.mu.Unlock()
		return nil, errors.New("interactive recovery authority changed")
	}
	current.RecoveryAttempts++
	current.Updated = time.Now().UTC()
	s.state.Jobs[j.ID] = current
	err = s.save()
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	j = current
	_, err = s.handoff(ctx, a, env, j.CaptureRunID)
	if err != nil {
		s.mu.Lock()
		current = s.state.Jobs[j.ID]
		if current.State == "needs-sign-in" {
			current.Error = err.Error()
			current.Updated = time.Now().UTC()
			if current.RecoveryAttempts >= 3 {
				current.State = "failed"
				current.InteractiveRecovery = false
			}
			s.state.Jobs[j.ID] = current
			err = errors.Join(err, s.save())
		}
		s.mu.Unlock()
		if current.State == "failed" {
			err = errors.Join(err, s.finishOwnedWorkflowCapture(a.ID, j.CaptureRunID))
		}
		return current, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return s.launchJobWithCapture(a, env, j, c)
}
