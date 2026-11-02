package service

import (
	"context"
	"errors"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/cua"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

type CleanupVerification struct {
	VerifiedAt  time.Time `json:"verified_at"`
	Method      string    `json:"method"`
	EvidenceRef string    `json:"evidence_ref"`
}

type CaptureRecord struct {
	HTTPObserver        *HTTPObserverCheckpoint `json:"http_observer,omitempty"`
	AppleWorker         *AppleWorker            `json:"appleevent_worker,omitempty"`
	BrowserTargetID     string                  `json:"browser_target_id,omitempty"`
	CleanupVerification *CleanupVerification    `json:"cleanup_verification,omitempty"`
	ProfileShutdown     *cua.ProfileShutdown    `json:"profile_shutdown,omitempty"`
	ProcessID           int                     `json:"process_id,omitempty"`
	RunID               string                  `json:"run_id"`
	AccountID           string                  `json:"account_id"`
	EnvironmentID       string                  `json:"environment_id"`
	TaskID              string                  `json:"task_id,omitempty"`
	State               string                  `json:"state"`
	Started             time.Time               `json:"started"`
	Ended               time.Time               `json:"ended,omitempty"`
	Error               string                  `json:"error,omitempty"`
	CleanupError        string                  `json:"cleanup_error,omitempty"`
	Coverage            *evidence.Coverage      `json:"coverage,omitempty"`
}

func (r CaptureRecord) cleanupUnresolved() bool {
	return (r.HTTPObserver != nil && !r.HTTPObserver.Closed && r.CleanupVerification == nil) || (r.AppleWorker != nil && !r.AppleWorker.Closed) || r.CleanupError != "" && r.CleanupVerification == nil
}

func (s *Service) begin() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing {
		return errors.New("service is shutting down")
	}
	s.calls.Add(1)
	return nil
}

// Close cancels owned work, waits for calls/workers to settle, then releases the
// OS lock. A canceled capture is explicitly interrupted, never a success stub.
func (s *Service) Close() error {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closing = true
		for _, cancel := range s.cancels {
			cancel()
		}
		s.mu.Unlock()
		// Let in-flight calls settle and end Cua sessions normally. A bounded fallback
		// cancels stuck subprocesses; their evidence records remain interrupted.
		force := time.AfterFunc(5*time.Second, s.cancel)
		defer force.Stop()
		s.calls.Wait()
		s.mu.Lock()
		runs := map[string]string{}
		pending := []<-chan struct{}{}
		for _, done := range s.captureDone {
			pending = append(pending, done)
		}
		for run, c := range s.captures {
			runs[run] = c.Scope.AccountID
		}
		s.mu.Unlock()
		for run, account := range runs {
			s.stopCapture(account, run)
		}
		s.cancel()
		s.workers.Wait()
		for _, done := range pending {
			<-done
		}
		s.closeErr = s.lock.Close()
	})
	return s.closeErr
}

func (s *Service) captureRecord(account, run string) (CaptureRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.state.Captures[run]
	if !ok || r.AccountID != account {
		return r, errors.New("capture unavailable")
	}
	return r, nil
}
func (s *Service) terminalCapture(run, state, message string, coverage *evidence.Coverage) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.state.Captures[run]
	if !ok {
		return errors.New("capture state missing")
	}
	r.State = state
	r.Error = message
	r.Ended = time.Now().UTC()
	r.Coverage = coverage
	s.state.Captures[run] = r
	for id, j := range s.state.Jobs {
		if j.InteractiveRecovery && j.CaptureRunID == run && j.State == "needs-sign-in" {
			j.State = "failed"
			j.Error = "interactive recovery capture ended before continuation"
			j.InteractiveRecovery = false
			j.Updated = time.Now().UTC()
			s.state.Jobs[id] = j
		}
	}
	if r.TaskID != "" {
		t := s.state.Tasks[r.TaskID]
		if t.State == "running" || t.State == "paused" || t.State == "needs-sign-in" || t.State == "verifying" {
			t.State = "interrupted"
			t.Reason = "capture ended before task outcome validation"
			t.Updated = time.Now().UTC()
			s.state.Tasks[t.ID] = t
		}
	}
	return s.save()
}

// Persist an honest terminal marker for captures interrupted by process death.
func (s *Service) recoverCaptures() error {
	for id, r := range s.state.Captures {
		// Older browser captures recorded restart uncertainty without a cleanup
		// fence. Preserve that uncertainty; absent ownership cannot be guessed.
		if r.State == "interrupted" && r.Error == "service restarted before capture completed; trailing evidence and runtime shutdown unverified" && r.CleanupError == "" {
			r.CleanupError = "Runtime cleanup unverified after service restart"
			s.state.Captures[id] = r
		}
		if r.State != "starting" && r.State != "running" && r.State != "stopping" {
			continue
		}
		r.State = "interrupted"
		r.Error = "service restarted before capture completed; trailing evidence and runtime shutdown unverified"
		if s.state.Environments[r.EnvironmentID].Kind == "macos-native" {
			r.CleanupError = "macOS daemon session and proxy cleanup unverified after service restart"
		} else if s.state.Environments[r.EnvironmentID].Kind == "linux-space" {
			r.CleanupError = "Linux MCP cleanup and last action outcome unverified after service restart"
		} else if s.state.Environments[r.EnvironmentID].Kind == "android-remote" {
			r.CleanupError = "Remote host control and last action outcome unverified after service restart; external device retained"
		} else if s.state.Environments[r.EnvironmentID].Kind == "android-usb" {
			r.CleanupError = "USB local control and last action outcome unverified after service restart; external device retained"
		} else if isAndroidKind(s.state.Environments[r.EnvironmentID].Kind) {
			r.CleanupError = "Android runtime cleanup unverified after service restart"
		} else {
			r.CleanupError = "Browser runtime cleanup unverified after service restart"
		}
		r.Ended = time.Now().UTC()
		s.state.Captures[id] = r
		_, e := s.Evidence.Append(evidence.Event{RunID: id, AccountID: r.AccountID, EnvironmentID: r.EnvironmentID, Kind: "capture.coverage", Data: map[string]any{"state": "interrupted", "missing_reason": r.Error, "coverage": map[string]any{"collector": "unknown after restart", "limitations": []string{"capture did not complete; final loss counts unknown"}}}}, nil)
		if e != nil {
			return e
		}
	}
	return nil
}
func (s *Service) callContext(ctx context.Context) (context.Context, func()) {
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(s.ctx, cancel)
	return ctx, func() { stop(); cancel() }
}

func (s *Service) environmentCleanupPendingLocked(environment string) bool {
	for _, r := range s.state.Captures {
		if r.EnvironmentID == environment && r.cleanupUnresolved() {
			return true
		}
	}
	return false
}
