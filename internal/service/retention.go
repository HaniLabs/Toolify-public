package service

import (
	"errors"
	"strings"
	"time"
)

type RetentionPolicy struct {
	Days                    int       `json:"days"`
	Enabled                 bool      `json:"enabled"`
	ProtectWorkflowEvidence bool      `json:"protect_workflow_evidence"`
	LastRun                 time.Time `json:"last_run,omitempty"`
	LastError               string    `json:"last_error,omitempty"`
	Deleted                 []string  `json:"deleted,omitempty"`
}
type RetentionReport struct {
	Cutoff    time.Time         `json:"cutoff"`
	Deleted   []string          `json:"deleted"`
	Preserved map[string]string `json:"preserved"`
}

func (s *Service) retention(account, op string, args map[string]any) (any, error) {
	if op == "retention.run" {
		return s.prune(account, time.Now().UTC())
	}
	s.provenance.Lock()
	defer s.provenance.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if op == "retention.get" {
		return s.state.Retention[account], nil
	}
	var input struct {
		Days    int   `json:"days"`
		Enabled bool  `json:"enabled"`
		Protect *bool `json:"protect_workflow_evidence"`
	}
	if e := decode(args, &input); e != nil {
		return nil, e
	}
	if input.Days < 1 || input.Days > 36500 {
		return nil, errors.New("retention days must be 1..36500")
	}
	policy := RetentionPolicy{Days: input.Days, Enabled: input.Enabled, ProtectWorkflowEvidence: true}
	if input.Protect != nil {
		policy.ProtectWorkflowEvidence = *input.Protect
	}
	s.state.Retention[account] = policy
	return policy, s.save()
}
func activeCapture(state string) bool {
	return state == "starting" || state == "running" || state == "stopping"
}
func (s *Service) prune(account string, now time.Time) (report RetentionReport, err error) {
	s.provenance.Lock()
	defer s.provenance.Unlock()
	s.mu.Lock()
	policy, ok := s.state.Retention[account]
	protected := map[string]string{}
	for id, c := range s.state.Captures {
		if c.AccountID == account && activeCapture(c.State) {
			protected[id] = "active capture"
		}
		if c.AccountID == account && c.cleanupUnresolved() {
			protected[id] = "unresolved runtime cleanup and recovery provenance"
		}
	}
	if session, exists := s.state.Sessions[account]; exists && session.Expires.After(now) {
		protected[session.RunID] = "live authentication handoff"
	}
	if policy.ProtectWorkflowEvidence {
		for _, j := range s.state.Jobs {
			if j.AccountID == account && j.CaptureRunID != "" {
				protected[j.CaptureRunID] = "job capture and recovery provenance"
			}
			if j.AccountID == account && j.Result != nil {
				refs := append([]string{}, j.Result.NativeEvidence...)
				refs = append(refs, j.Result.InteractiveEvidence...)
				refs = append(refs, j.Result.HybridEvidence...)
				for _, ref := range refs {
					if run, _, ok := strings.Cut(ref, "/"); ok {
						protected[run] = "workflow job operation provenance"
					}
				}
			}
			if j.AccountID == account && j.Validation != nil {
				run, _, ok := strings.Cut(j.Validation.OutcomeEvidence, "/")
				if ok {
					protected[run] = "approved validation job provenance"
				}
			}
		}
	}
	s.mu.Unlock()
	if !ok || !policy.Enabled {
		return report, errors.New("retention is not enabled")
	}
	report = RetentionReport{Cutoff: now.Add(-time.Duration(policy.Days) * 24 * time.Hour), Deleted: []string{}, Preserved: protected}
	defer func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		current := s.state.Retention[account]
		current.LastRun = now
		current.Deleted = report.Deleted
		if err != nil {
			current.LastError = err.Error()
		} else {
			current.LastError = ""
		}
		s.state.Retention[account] = current
		if e := s.save(); e != nil && err == nil {
			err = e
		}
	}()
	if policy.ProtectWorkflowEvidence {
		runs, e := s.Workflows.ProtectedRuns(account)
		if e != nil {
			return report, e
		}
		for run := range runs {
			report.Preserved[run] = "saved workflow provenance"
		}
	}
	for _, run := range s.Evidence.Runs(account) {
		if !run.LastEvent.Before(report.Cutoff) {
			continue
		}
		if report.Preserved[run.RunID] != "" {
			continue
		}
		if e := s.Evidence.DeleteRun(account, run.RunID); e != nil {
			return report, e
		}
		report.Deleted = append(report.Deleted, run.RunID)
		s.mu.Lock()
		if c, exists := s.state.Captures[run.RunID]; exists {
			c.State = "deleted"
			s.state.Captures[run.RunID] = c
		}
		if session, exists := s.state.Sessions[account]; exists && session.RunID == run.RunID {
			delete(s.state.Sessions, account)
		}
		s.mu.Unlock()
	}
	return report, nil
}
func (s *Service) pruneDue(now time.Time) {
	s.mu.Lock()
	accounts := []string{}
	for account, p := range s.state.Retention {
		if p.Enabled && (p.LastRun.IsZero() || now.Sub(p.LastRun) >= time.Minute) {
			accounts = append(accounts, account)
		}
	}
	s.mu.Unlock()
	for _, account := range accounts {
		_, err := s.prune(account, now)
		s.audit("scheduler", "retention.run", account, err)
	}
}
