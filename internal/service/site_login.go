package service

import (
	"context"
	"errors"
	"net/url"
	"runtime"
	"strconv"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/keyvault"
)

type siteLoginSession interface {
	Begin(context.Context) (keyvault.LoginView, error)
	ContinueAfterUserApproval(context.Context) (keyvault.LoginView, error)
	View() keyvault.LoginView
}

func (s *Service) siteLoginCapabilities() map[string]any {
	return map[string]any{"configured": runtime.GOOS == "darwin" && s.SpacesBrowser.CLI != "" && s.SpacesBrowser.Home != "" && s.SpacesBrowser.Runtime != "", "operations": []string{"auth.login.request", "auth.login.continue", "auth.login.get"}, "owner_only": true, "approved_password_delivery_verified": false, "scope": "exact owned Spaces browser; initialized unlocked existing provider required; explicit user continuation; no setup/unlock, approval or automatic retry; independent identity verification required, currently controlled loopback only"}
}

// SiteLoginRecord is private service state. Do not return it through tools.
type SiteLoginRecord struct {
	ID        string                `json:"id"`
	AccountID string                `json:"account_id"`
	RunID     string                `json:"run_id"`
	Revision  uint64                `json:"revision"`
	Attempt   keyvault.LoginAttempt `json:"attempt"`
	Updated   time.Time             `json:"updated"`
}
type SiteLoginView struct {
	StartedAt        *time.Time `json:"started_at,omitempty"`
	FailureReason    string     `json:"failure_reason,omitempty"`
	Available        bool       `json:"available"`
	ObservedAt       time.Time  `json:"observed_at,omitempty"`
	ID               string     `json:"attempt_id,omitempty"`
	RunID            string     `json:"run_id"`
	Phase            string     `json:"phase"`
	Submitted        bool       `json:"submitted"`
	IdentityVerified bool       `json:"identity_verified"`
	Instruction      string     `json:"instruction"`
}

func siteLoginView(r SiteLoginRecord) SiteLoginView {
	v := SiteLoginView{Available: true, ObservedAt: r.Updated, ID: r.ID, RunID: r.RunID, Phase: r.Attempt.Phase, Submitted: r.Attempt.Submitted, IdentityVerified: r.Attempt.Phase == "identity-verified"}
	v.StartedAt = r.Attempt.StartedAt
	v.FailureReason = keyvault.PublicLoginFailure(r.Attempt.FailureReason)
	if v.Phase == "uncertain" && v.FailureReason == "" {
		v.FailureReason = "outcome_unknown"
	}
	switch v.Phase {
	case "none":
		v.Instruction = "The owner can request saved-password sign-in for this account's configured page."
	case "awaiting-approval":
		v.Instruction = "Approve this sign-in in Cua, then promptly continue this attempt. Provider requests can expire; this saved status does not confirm approval or current provider availability. Do not repeat the request."
	case "filled-unverified":
		v.Instruction = "Complete any challenge in this same browser, then verify the configured account identity. Form submission alone does not verify sign-in."
	case "identity-verified":
		v.Instruction = "Independent identity verification succeeded at the recorded time; continuing the task or job rechecks authentication."
	default:
		v.Instruction = "This attempt cannot be replayed. Stop capture and resolve any cleanup fence; inspect the site before starting new work."
	}
	return v
}

func (s *Service) siteLogin(ctx context.Context, principal string, a Account, env Environment, op string, args map[string]any) (any, error) {
	if principal != "owner" {
		return nil, errors.New("owner required for saved-password sign-in")
	}
	allowed := map[string]bool{"account_id": true, "run_id": true}
	if op != "auth.login.get" {
		allowed["expected_revision"] = true
	}
	if op == "auth.login.continue" {
		allowed["attempt_id"] = true
		allowed["approved_in_cua"] = true
	}
	for k := range args {
		if !allowed[k] {
			return nil, errors.New("unsupported sign-in argument")
		}
	}
	run := stringArg(args, "run_id")
	if run == "" {
		return nil, errors.New("run_id required")
	}
	s.mu.Lock()
	rec, exists := s.state.SiteLogins[run]
	capRecord, capExists := s.state.Captures[run]
	s.mu.Unlock()
	if !capExists || capRecord.AccountID != a.ID || (exists && rec.AccountID != a.ID) {
		return nil, errors.New("account capture unavailable")
	}
	if op == "auth.login.get" {
		if !exists {
			rec = SiteLoginRecord{RunID: run, Attempt: keyvault.LoginAttempt{Phase: "none"}}
		}
		v := siteLoginView(rec)
		v.Available = capRecord.State == "running" && env.Kind == "browser" && env.BrowserRuntime == "spaces" && a.SignInURL != "" && a.ExpectedIdentity != "" && a.IdentityURL != "" && (a.CredentialMode == "" || a.CredentialMode == scopedCookieMode)
		if capRecord.State != "running" {
			v.Instruction = "This browser is closed. The result is historical; this attempt cannot be resumed."
		}
		return v, nil
	}
	var guard struct {
		Revision *uint64 `json:"expected_revision"`
	}
	if decode(args, &guard) != nil || guard.Revision == nil || *guard.Revision != a.Revision {
		return nil, errors.New("current expected_revision required")
	}
	if env.Kind != "browser" || env.BrowserRuntime != "spaces" || a.CredentialMode != "" && a.CredentialMode != scopedCookieMode {
		return nil, errors.New("saved-password sign-in requires a Spaces browser account")
	}
	u, err := url.Parse(a.SignInURL)
	if err != nil || u.User != nil || a.SignInURL == "" || !contains(env.Origins, u.Scheme+"://"+u.Host) || a.ExpectedIdentity == "" || a.IdentityURL == "" {
		return nil, errors.New("configured sign-in origin and account identity required")
	}
	c, err := s.capture(a.ID, run)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	s.mu.Lock()
	rec, exists = s.state.SiteLogins[run]
	live := s.captures[run] == c && s.state.Captures[run].State == "running" && s.state.Accounts[a.ID].Revision == a.Revision && !s.activityLocked(a.ID).blocked
	taskOK := c.TaskID == "" || contains([]string{"paused", "needs-sign-in"}, s.state.Tasks[c.TaskID].State)
	jobOK := c.WorkflowOwner == "" || c.WorkflowOwner == c.RecoveryJobID && c.RecoveryJobID != "" && s.state.Jobs[c.RecoveryJobID].State == "needs-sign-in"
	s.mu.Unlock()
	if !live || !taskOK || !jobOK || c.Browser == nil || c.ctx.Err() != nil || ctx.Err() != nil {
		return nil, errors.New("sign-in requires an idle capture or paused recovery in the same live browser")
	}
	if op == "auth.login.request" {
		if exists || c.SiteLogin != nil {
			return nil, errors.New("capture already has a sign-in attempt; inspect its status")
		}
		id := evidence.ID()
		rec = SiteLoginRecord{ID: id, AccountID: a.ID, RunID: run, Revision: a.Revision}
		journal := func(attempt keyvault.LoginAttempt) error {
			s.mu.Lock()
			if (attempt.Phase == "requesting" || attempt.Phase == "filling") && (c.ctx.Err() != nil || s.captures[run] != c || s.state.Accounts[a.ID].Revision != a.Revision || s.activityLocked(a.ID).blocked) {
				s.mu.Unlock()
				return errors.New("sign-in authority changed")
			}
			s.state.SiteLogins[run] = SiteLoginRecord{ID: id, AccountID: a.ID, RunID: run, Revision: a.Revision, Attempt: attempt, Updated: time.Now().UTC()}
			err := s.save()
			s.mu.Unlock()
			if err == nil && s.siteLoginBoundary != nil {
				s.siteLoginBoundary(run, attempt.Phase)
			}
			return err
		}
		if s.siteLoginFactory != nil {
			c.SiteLogin, err = s.siteLoginFactory(c.Browser, a, journal)
		} else {
			c.SiteLogin, err = c.Browser.NewSiteLogin(a.ID, strconv.FormatUint(a.Revision, 10), a.SignInURL, principal, journal)
		}
		if err != nil {
			return nil, err
		}
	} else {
		if !exists || rec.Revision != a.Revision || c.SiteLogin == nil || rec.ID != stringArg(args, "attempt_id") || args["approved_in_cua"] != true {
			return nil, errors.New("same live attempt and explicit approval acknowledgement required")
		}
	}
	// Account revocation cancels this request; the bound transport then terminates
	// only its private MCP client. The capture remains fenced for owner cleanup.
	var v keyvault.LoginView
	if op == "auth.login.request" {
		v, err = c.SiteLogin.Begin(ctx)
	} else {
		v, err = c.SiteLogin.ContinueAfterUserApproval(ctx)
	}
	if v.Phase == "new" {
		c.SiteLogin = nil
		return nil, err
	}
	c.LastSnapshot = ""
	s.mu.Lock()
	if saved, ok := s.state.SiteLogins[run]; ok {
		rec = saved
	}
	if rec.Attempt.Phase != v.Phase || rec.Attempt.FailureReason != v.FailureReason {
		rec.Attempt.Phase = v.Phase
		rec.Attempt.FailureReason = v.FailureReason
		rec.Updated = time.Now().UTC()
		s.state.SiteLogins[run] = rec
		err = errors.Join(err, s.save())
	}
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return siteLoginView(rec), nil
}
