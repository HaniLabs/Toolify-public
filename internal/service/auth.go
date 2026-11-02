package service

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/broker"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

type SessionRef struct {
	AccountRevision uint64    `json:"account_revision,omitempty"`
	PolicySHA256    string    `json:"policy_sha256,omitempty"`
	Kind            string    `json:"kind,omitempty"`
	VerifiedAt      time.Time `json:"verified_at,omitempty"`
	RunID           string    `json:"run_id"`
	Artifact        string    `json:"artifact"`
	Identity        string    `json:"identity"`
	Expires         time.Time `json:"expires"`
}
type SessionMaterial struct {
	Cookies         []broker.Cookie `json:"cookies,omitempty"`
	AccountRevision uint64          `json:"account_revision,omitempty"`
	PolicySHA256    string          `json:"policy_sha256,omitempty"`
	Bearer          string          `json:"bearer,omitempty"`
	Cookie          string          `json:"cookie"`
	Identity        string          `json:"identity"`
	Origin          string          `json:"origin"`
	Expires         time.Time       `json:"expires"`
}

// Handoff requires a configured, read-only identity endpoint and validates actual
// cookies in an independent Go HTTP client before accepting transferable auth.
func (s *Service) handoff(ctx context.Context, a Account, env Environment, run string) (any, error) {
	material, err := s.handoffMaterial(ctx, a, env, run)
	if err != nil {
		return nil, err
	}
	return map[string]any{"identity": material.Identity, "verified": true, "expires": material.Expires, "handoff": "browser cookies accepted by independent Go client"}, nil
}
func (s *Service) handoffMaterial(ctx context.Context, a Account, env Environment, run string) (SessionMaterial, error) {
	if a.CredentialMode == "bearer" {
		return SessionMaterial{}, errors.New("bearer account requires owner credential import; browser cookies cannot replace it")
	}
	if a.ExpectedIdentity == "" || a.IdentityURL == "" {
		return SessionMaterial{}, errors.New("account identity contract not configured")
	}
	u, e := url.Parse(a.IdentityURL)
	if a.CredentialMode != scopedCookieMode && (e != nil || u.Hostname() != "127.0.0.1" || !contains(env.Origins, u.Scheme+"://"+u.Host)) {
		return SessionMaterial{}, errors.New("identity handoff currently requires controlled loopback origin")
	}
	c, e := s.capture(a.ID, run)
	if e != nil {
		return SessionMaterial{}, e
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.SiteLogin != nil && c.SiteLogin.View().Phase != "filled-unverified" {
		return SessionMaterial{}, errors.New("saved-password attempt must finish before identity verification; uncertain attempts require capture cleanup")
	}
	if a.CredentialMode == scopedCookieMode {
		return s.handoffScopedCookiesLocked(ctx, a, env, run, c)
	}
	raw, e := c.Observer.Cookies(ctx, a.IdentityURL)
	if e != nil {
		return SessionMaterial{}, e
	}
	var cookies struct {
		Cookies []struct {
			Name    string  `json:"name"`
			Value   string  `json:"value"`
			Expires float64 `json:"expires"`
			Secure  bool    `json:"secure"`
		} `json:"cookies"`
	}
	if e = json.Unmarshal(raw, &cookies); e != nil {
		return SessionMaterial{}, e
	}
	pairs := []string{}
	expires := time.Now().UTC().Add(10 * time.Minute)
	for _, cookie := range cookies.Cookies {
		if cookie.Secure && u.Scheme != "https" {
			continue
		}
		if strings.ContainsAny(cookie.Name+cookie.Value, "\r\n;") {
			return SessionMaterial{}, errors.New("invalid cookie encoding")
		}
		if cookie.Expires > 0 {
			t := time.Unix(int64(cookie.Expires), 0)
			if !t.After(time.Now()) {
				continue
			}
			if t.Before(expires) {
				expires = t
			}
		}
		pairs = append(pairs, cookie.Name+"="+cookie.Value)
	}
	if len(pairs) == 0 {
		return SessionMaterial{}, errors.New("needs-sign-in: no usable browser cookies")
	}
	material := SessionMaterial{Cookie: strings.Join(pairs, "; "), Origin: u.Scheme + "://" + u.Host, Expires: expires}
	identity, e := verifyIdentity(ctx, a.IdentityURL, material.Cookie, env.HTTPProxy)
	if e != nil {
		return SessionMaterial{}, e
	}
	if identity != a.ExpectedIdentity {
		return SessionMaterial{}, errors.New("needs-sign-in: wrong active account")
	}
	material.Identity = identity
	b, _ := json.Marshal(material)
	v, e := s.Evidence.Append(evidence.Event{RunID: run, AccountID: a.ID, EnvironmentID: env.ID, Kind: "auth.handoff", Data: map[string]any{"identity": identity, "verified_by": "independent Go HTTP identity request", "expires": expires, "session_material": "protected; not exposed to agent tools"}}, b)
	if e != nil {
		return SessionMaterial{}, e
	}
	ref := SessionRef{RunID: run, Artifact: v.Artifact, Identity: identity, Expires: expires}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.activityLocked(a.ID).blocked {
		return SessionMaterial{}, errors.New("account authority changed during handoff")
	}
	s.state.Sessions[a.ID] = ref
	if c.SiteLogin != nil {
		login := s.state.SiteLogins[run]
		login.Attempt.Phase = "identity-verified"
		login.Updated = time.Now().UTC()
		s.state.SiteLogins[run] = login
	}
	err := s.save()
	if err == nil {
		c.SiteLogin = nil
	}
	return material, err
}
func verifyIdentity(ctx context.Context, endpoint, cookie string, route *broker.Proxy) (string, error) {
	// An omitted path in an existing cookie identity URL has always meant GET
	// /. Canonicalize that equivalent URL before applying fixed-path validation.
	if u, err := url.Parse(endpoint); err == nil && u.Path == "" && u.RawPath == "" {
		u.Path = "/"
		endpoint = u.String()
	}
	return broker.VerifyCookie(ctx, broker.Rule{ID: "identity.verify", URL: endpoint, Method: "GET", Network: "loopback", ReadOnly: true, Auth: true, MaxCalls: 1, MaxResponseBytes: 65536, Proxy: route}, cookie)
}
func (s *Service) session(ctx context.Context, a Account) (SessionMaterial, error) {
	s.mu.Lock()
	ref, ok := s.state.Sessions[a.ID]
	s.mu.Unlock()
	if !ok || !ref.Expires.After(time.Now()) {
		return SessionMaterial{}, errors.New("needs-sign-in: session absent or expired")
	}
	raw, e := s.Evidence.Raw(a.ID, ref.RunID, ref.Artifact)
	if e != nil {
		return SessionMaterial{}, errors.New("needs-sign-in: session material unavailable")
	}
	var material SessionMaterial
	if e = json.Unmarshal(raw, &material); e != nil {
		return material, e
	}
	if a.CredentialMode == scopedCookieMode {
		s.mu.Lock()
		env := s.state.Environments[a.EnvironmentID]
		s.mu.Unlock()
		return s.scopedCookieSession(ctx, a, env, ref, material)
	}
	if len(material.Cookies) > 0 || ref.Kind == scopedCookieMode {
		return SessionMaterial{}, errors.New("needs-sign-in: incompatible scoped credential mode")
	}
	if a.CredentialMode == "bearer" {
		s.mu.Lock()
		env := s.state.Environments[a.EnvironmentID]
		s.mu.Unlock()
		rule, err := bearerIdentityRule(a, env)
		if err != nil || ref.Kind != "bearer" || material.Cookie != "" || material.Origin != broker.Origin(a.IdentityURL) || !material.Expires.Equal(ref.Expires) || material.Identity != ref.Identity || !broker.ValidBearer(material.Bearer) {
			return SessionMaterial{}, errors.New("needs-sign-in: bearer credential binding invalid")
		}
		identity, err := broker.VerifyBearerAt(ctx, rule, material.Bearer, bearerIdentityClaim(a))
		if err != nil {
			return SessionMaterial{}, err
		}
		if identity != a.ExpectedIdentity || identity != material.Identity {
			return SessionMaterial{}, errors.New("needs-sign-in: bearer account identity changed")
		}
		if !material.Expires.After(time.Now()) {
			return SessionMaterial{}, errors.New("needs-sign-in: bearer credential expired during verification")
		}
		return material, nil
	}
	if material.Bearer != "" || ref.Kind == "bearer" {
		return SessionMaterial{}, errors.New("needs-sign-in: incompatible credential mode")
	}
	s.mu.Lock()
	env := s.state.Environments[a.EnvironmentID]
	s.mu.Unlock()
	identity, e := verifyIdentity(ctx, a.IdentityURL, material.Cookie, env.HTTPProxy)
	if e != nil {
		return material, e
	}
	if identity != a.ExpectedIdentity || identity != material.Identity {
		return material, errors.New("needs-sign-in: account identity changed")
	}
	return material, nil
}

func (s *Service) recoverJob(ctx context.Context, a Account, env Environment, op string, args map[string]any) (any, error) {
	s.recoveryMu.Lock()
	defer s.recoveryMu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	id := stringArg(args, "job_id")
	s.mu.Lock()
	j, ok := s.state.Jobs[id]
	s.mu.Unlock()
	if !ok || j.AccountID != a.ID || j.State != "needs-sign-in" && j.State != "needs-reconciliation" {
		return nil, errors.New("job does not require sign-in")
	}
	if v, loadErr := s.Workflows.Get(j.VersionID); loadErr == nil && browserWorkflowMode(v.Spec.Mode) {
		return s.recoverInteractiveJob(ctx, a, env, j, v, op)
	}
	if j.RecoveryAttempts >= 3 {
		return nil, errors.New("recovery attempt limit exhausted")
	}
	if op == "job.takeover" {
		if a.CredentialMode == "bearer" {
			return map[string]any{"state": "needs-sign-in", "credential_mode": "bearer", "instruction": "Owner must replace the key using private-file credential-import, then explicitly call job.continue; no browser session is opened"}, nil
		}
		if j.CaptureRunID != "" {
			if _, e := s.capture(a.ID, j.CaptureRunID); e == nil {
				return map[string]any{"run_id": j.CaptureRunID, "state": "needs-sign-in", "instruction": "Complete sign-in in this Cua browser; then call job.continue"}, nil
			}
		}
		if a.SignInURL == "" {
			return nil, errors.New("sign_in_url is not configured")
		}
		u, e := url.Parse(a.SignInURL)
		if e != nil || !contains(env.Origins, u.Scheme+"://"+u.Host) {
			return nil, errors.New("sign-in origin not allowed")
		}
		result, e := s.startCaptureContext(ctx, a, env)
		if e != nil {
			return nil, e
		}
		run := result.(map[string]any)["run_id"].(string)
		_, e = s.action(ctx, a.ID, env, map[string]any{"run_id": run, "tool": "browser_navigate", "arguments": map[string]any{"url": a.SignInURL}})
		if e != nil {
			s.stopCapture(a.ID, run)
			return nil, e
		}
		j.CaptureRunID = run
		s.mu.Lock()
		if s.state.Jobs[id].State != j.State {
			s.mu.Unlock()
			s.stopCapture(a.ID, run)
			return nil, errors.New("job state changed during takeover")
		}
		s.state.Jobs[id] = j
		e = s.save()
		s.mu.Unlock()
		return map[string]any{"run_id": run, "state": "needs-sign-in", "instruction": "Complete sign-in in this Cua browser; then call job.continue"}, e
	}
	initialState := j.State
	j.RecoveryAttempts++
	var e error
	if j.CaptureRunID != "" {
		_, e = s.handoff(ctx, a, env, j.CaptureRunID)
	} else {
		_, e = s.session(ctx, a)
	}
	if e != nil {
		j.Error = e.Error()
		if j.RecoveryAttempts >= 3 && !uncertain(j) {
			j.State = "failed"
		}
		j.Updated = time.Now().UTC()
		s.mu.Lock()
		if s.state.Jobs[id].State != initialState {
			s.mu.Unlock()
			return nil, errors.New("job state changed during recovery")
		}
		s.state.Jobs[id] = j
		saveErr := s.save()
		s.mu.Unlock()
		if saveErr != nil {
			return nil, saveErr
		}
		return j, e
	}
	if j.CaptureRunID != "" {
		if _, e = s.stopCapture(a.ID, j.CaptureRunID); e != nil {
			return nil, e
		}
		j.CaptureRunID = ""
	}
	if uncertain(j) {
		s.mu.Lock()
		current := s.state.Jobs[id]
		current.CaptureRunID = ""
		current.RecoveryAttempts = j.RecoveryAttempts
		s.state.Jobs[id] = current
		saveErr := s.save()
		s.mu.Unlock()
		if saveErr != nil {
			return nil, saveErr
		}
		return s.reconcileJob(ctx, a, env, j.ID)
	}
	if j.Plan != nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		current := s.state.Jobs[id]
		if current.State != "needs-sign-in" {
			return nil, errors.New("job state changed during recovery")
		}
		j.State = "needs-approval"
		j.ApprovedAt = time.Time{}
		j.Error = "identity recovered; owner must approve the still-valid plan again"
		s.state.Jobs[id] = j
		return j, s.save()
	}
	return s.launchJob(a, env, j)
}
