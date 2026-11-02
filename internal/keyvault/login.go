package keyvault

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/jsonvalue"
)

// LoginPlan and LoginAttempt are private journal records, never API responses.
// The caller must authorize the account/revision and hold its browser lease.
type LoginPlan struct {
	Provider Config `json:"provider"`
	Account  string `json:"account"`
	Revision string `json:"revision"`
	URL      string `json:"url"`
	Actor    string `json:"actor"`
	Space    string `json:"space"`
	Session  string `json:"session"`
	TargetID string `json:"target_id"`
	TabID    string `json:"tab_id"`
}

type LoginAttempt struct {
	StartedAt     *time.Time `json:"started_at,omitempty"`
	FailureReason string     `json:"failure_reason,omitempty"`
	Plan          LoginPlan  `json:"plan"`
	Phase         string     `json:"phase"`
	RequestID     string     `json:"request_id,omitempty"`
	Submitted     bool       `json:"submitted"`
}

// LoginView deliberately conveys neither credentials nor verified identity.
type LoginView struct {
	StartedAt        *time.Time `json:"started_at,omitempty"`
	FailureReason    string     `json:"failure_reason,omitempty"`
	Phase            string     `json:"phase"`
	Submitted        bool       `json:"submitted"`
	IdentityVerified bool       `json:"identity_verified"`
}

// Login serializes one consent request. Journal must durably replace the private
// record before returning nil; failures fence this object and never trigger retry.
// Send is trusted transport, not a caller supplied API parameter.
type Login struct {
	mu      sync.Mutex
	attempt LoginAttempt
	journal func(LoginAttempt) error
	ready   func(context.Context) Report
	send    func(context.Context, LoginPlan, string) ([]byte, error)
}

func NewLogin(plan LoginPlan, journal func(LoginAttempt) error, ready func(context.Context) Report, send func(context.Context, LoginPlan, string) ([]byte, error)) (*Login, error) {
	for _, value := range []string{plan.Account, plan.Revision, plan.Actor, plan.Space, plan.Session, plan.TargetID, plan.TabID, plan.Provider.Binary, plan.Provider.Home} {
		if value == "" || len(value) > 4096 || strings.ContainsAny(value, "\x00\r\n") {
			return nil, errors.New("login binding incomplete")
		}
	}
	if _, err := loginOrigin(plan.URL); err != nil {
		return nil, err
	}
	if journal == nil || ready == nil || send == nil {
		return nil, errors.New("login requires durable journal and bound provider")
	}
	return &Login{attempt: LoginAttempt{Plan: plan, Phase: "new"}, journal: journal, ready: ready, send: send}, nil
}

func (l *Login) View() LoginView {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.view()
}
func (l *Login) view() LoginView {
	return LoginView{Phase: l.attempt.Phase, Submitted: l.attempt.Submitted, StartedAt: l.attempt.StartedAt, FailureReason: PublicLoginFailure(l.attempt.FailureReason)}
}

// InterruptLogin is applied on recovery. Even pending approvals cannot be used
// by a replacement browser. This never cancels or approves the provider request.
func InterruptLogin(a LoginAttempt) LoginAttempt {
	switch a.Phase {
	case "new", "requesting", "awaiting-approval", "filling":
		a.Phase = "interrupted"
		a.FailureReason = string(LoginInterrupted)
	}
	return a
}

func (l *Login) save(phase string) error {
	l.attempt.Phase = phase
	if err := l.journal(l.attempt); err != nil {
		l.attempt.Phase = "uncertain"
		l.attempt.FailureReason = string(LoginJournalFailed)
		return errors.New("login journal failed; attempt fenced")
	}
	return nil
}

func (l *Login) Begin(ctx context.Context) (LoginView, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.attempt.Phase != "new" {
		return l.view(), errors.New("login attempt already started")
	}
	return l.step(ctx, false)
}

// ContinueAfterUserApproval must be invoked only for a new explicit user
// continuation. It does not grant approval: Cua still enforces its own consent.
// There is deliberately no timer, poll loop, automatic retry or resume method.
func (l *Login) ContinueAfterUserApproval(ctx context.Context) (LoginView, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.attempt.Phase != "awaiting-approval" {
		return l.view(), errors.New("login continuation unavailable")
	}
	return l.step(ctx, true)
}

func (l *Login) step(ctx context.Context, continuing bool) (LoginView, error) {
	if ctx.Err() != nil {
		return l.view(), errors.New("login canceled before dispatch")
	}
	r := l.ready(ctx)
	if !r.RequestsReady || ctx.Err() != nil {
		return l.view(), errors.New("login provider is not request-ready")
	}
	phase := "requesting"
	if continuing {
		phase = "filling"
	} else {
		now := time.Now().UTC()
		l.attempt.StartedAt = &now
	}
	l.attempt.FailureReason = ""
	if err := l.save(phase); err != nil {
		return l.view(), err
	}
	raw, err := l.send(ctx, l.attempt.Plan, l.attempt.RequestID)
	if err == nil && ctx.Err() == nil {
		err = l.accept(raw, continuing)
	} else {
		if err == nil || ctx.Err() != nil {
			err = LoginTransportUnavailable
		}
	}
	if err != nil {
		l.attempt.FailureReason = loginFailureReason(err)
		_ = l.save("uncertain")
		return l.view(), errors.New("login outcome uncertain; no retry permitted")
	}
	err = l.save(l.attempt.Phase)
	return l.view(), err
}

func (l *Login) accept(raw []byte, continuing bool) error {
	if len(raw) > 16384 {
		return LoginResponseInvalid
	}
	if _, err := jsonvalue.Decode(raw); err != nil {
		return LoginResponseInvalid
	}
	var r struct {
		Status    string `json:"status"`
		RequestID string `json:"request_id"`
		Space     string `json:"space"`
		URL       string `json:"url"`
		Origin    string `json:"origin"`
		Session   string `json:"session"`
		TargetID  string `json:"target_id"`
		TabID     string `json:"tab_id"`
		Submitted *bool  `json:"submitted"`
	}
	p := l.attempt.Plan
	if json.Unmarshal(raw, &r) != nil {
		return LoginResponseInvalid
	}
	if r.Space != p.Space {
		return LoginBindingMismatch
	}
	switch r.Status {
	case "pending":
		if r.RequestID == "" || len(r.RequestID) > 256 || strings.ContainsAny(r.RequestID, "\x00\r\n") || (continuing && r.RequestID != l.attempt.RequestID) || (r.URL != "" && r.URL != p.URL) || (!continuing && r.URL != p.URL) {
			return LoginBindingMismatch
		}
		l.attempt.RequestID = r.RequestID
		l.attempt.Phase = "awaiting-approval"
	case "filled":
		expected, _ := loginOrigin(p.URL)
		actual, err := loginOrigin(r.Origin)
		if !continuing || err != nil || actual != expected || r.Origin != actual || r.Session != p.Session || r.TargetID != p.TargetID || r.TabID != p.TabID || r.Submitted == nil {
			return LoginBindingMismatch
		}
		l.attempt.Phase = "filled-unverified"
		l.attempt.Submitted = *r.Submitted
	default:
		return LoginResponseInvalid
	}
	return nil
}

func loginOrigin(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || len(raw) > 4096 || strings.TrimSpace(raw) != raw || u.User != nil || u.Hostname() == "" || u.Fragment != "" || u.Opaque != "" || (u.Scheme != "https" && u.Scheme != "http") {
		return "", errors.New("invalid login URL")
	}
	if u.Scheme == "http" {
		ip := net.ParseIP(u.Hostname())
		if ip == nil || !ip.IsLoopback() {
			return "", errors.New("login requires HTTPS or literal loopback")
		}
	}
	host := strings.ToLower(u.Host)
	if (u.Scheme == "https" && u.Port() == "443") || (u.Scheme == "http" && u.Port() == "80") {
		host = strings.ToLower(u.Hostname())
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
	}
	return u.Scheme + "://" + host, nil
}
