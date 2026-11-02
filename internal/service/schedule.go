package service

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

type Schedule struct {
	Principal       string          `json:"principal"`
	AccountRevision uint64          `json:"account_revision"`
	ID              string          `json:"id"`
	AccountID       string          `json:"account_id"`
	VersionID       string          `json:"version_id"`
	Input           json.RawMessage `json:"input"`
	Next            time.Time       `json:"next"`
	IntervalSeconds int             `json:"interval_seconds"`
	Enabled         bool            `json:"enabled"`
	LastJob         string          `json:"last_job,omitempty"`
	LastError       string          `json:"last_error,omitempty"`
}

// Tick schedules at most one missed occurrence; restarts do not cause catch-up bursts.
func (s *Service) Tick(ctx context.Context, now time.Time) {
	if s.begin() != nil {
		return
	}
	defer s.calls.Done()
	defer s.pruneDue(now)
	s.mu.Lock()
	due := []Schedule{}
	for id, sch := range s.state.Schedules {
		if sch.Enabled && !sch.Next.After(now) {
			due = append(due, sch)
			sch.LastError = "dispatch claimed; completion pending; do not blindly replay after crash"
			if sch.IntervalSeconds == 0 {
				sch.Enabled = false
			} else {
				sch.Next = now.Add(time.Duration(sch.IntervalSeconds) * time.Second)
			}
			s.state.Schedules[id] = sch
		}
	}
	if len(due) > 0 {
		if e := s.save(); e != nil {
			s.mu.Unlock()
			return
		}
	}
	s.mu.Unlock()
	for _, sch := range due {
		select {
		case <-ctx.Done():
			return
		default:
		}
		principal := sch.Principal
		_, done, a, env, e := s.admitAccount(ctx, principal, sch.AccountID, "workflow.run")
		var j Job
		if e == nil {
			if a.Revision != sch.AccountRevision {
				e = errors.New("schedule authority revision changed")
			} else {
				j, e = s.enqueue(a, env, principal, sch.VersionID, sch.Input)
			}
			done()
		}
		s.mu.Lock()
		current := s.state.Schedules[sch.ID]
		if e != nil {
			current.LastError = e.Error()
		} else {
			current.LastError = ""
			current.LastJob = j.ID
		}
		s.state.Schedules[sch.ID] = current
		s.save()
		s.mu.Unlock()
	}
}
func (s *Service) schedule(principal, account, op string, args map[string]any) (any, error) {
	if op == "schedule.create" {
		var sch Schedule
		if e := decode(args, &sch); e != nil {
			return nil, e
		}
		v, e := s.Workflows.Get(sch.VersionID)
		if e != nil || v.Spec.AccountID != account || !v.Validated {
			return nil, errors.New("schedule requires a validated account workflow")
		}
		if err := workflow.ValidateInput(v.Spec, sch.Input); err != nil {
			return nil, err
		}
		if !v.Spec.ReadOnly {
			return nil, errors.New("write schedules unavailable; each run needs explicit owner approval")
		}
		if sch.Next.IsZero() || sch.Next.Before(time.Now().Add(-time.Second)) {
			return nil, errors.New("future next timestamp required")
		}
		if sch.IntervalSeconds != 0 && sch.IntervalSeconds < 60 {
			return nil, errors.New("recurrence minimum is 60 seconds")
		}
		sch.ID = evidence.ID()
		sch.AccountID = account
		sch.Enabled = true
		sch.LastError = ""
		sch.LastJob = ""
		s.mu.Lock()
		defer s.mu.Unlock()
		a := s.state.Accounts[account]
		if !allowedOperation(a, principal, "workflow.run") {
			return nil, errors.New("schedule creator requires workflow.run permission")
		}
		if _, e := authorizedWorkflowRules(a, s.state.Environments[a.EnvironmentID], principal, v.Spec); e != nil {
			return nil, e
		}
		sch.Principal = principal
		sch.AccountRevision = a.Revision
		s.state.Schedules[sch.ID] = sch
		return sch, s.save()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sch, ok := s.state.Schedules[stringArg(args, "schedule_id")]
	if !ok || sch.AccountID != account {
		return nil, errors.New("schedule unavailable")
	}
	if op == "schedule.cancel" {
		sch.Enabled = false
		s.state.Schedules[sch.ID] = sch
		return sch, s.save()
	}
	return sch, nil
}
func (s *Service) RunScheduler(ctx context.Context) {
	timer := time.NewTicker(time.Second)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case t := <-timer.C:
			s.Tick(ctx, t.UTC())
		}
	}
}
