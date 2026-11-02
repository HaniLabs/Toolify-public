package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"net/url"
	"strings"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/broker"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

const scopedCookieMode = "scoped-cookie"

type CookieSelector struct {
	Name   string `json:"name"`
	Domain string `json:"domain"`
	Path   string `json:"path"`
}
type BrowserCookiePolicy struct {
	Cookies         []CookieSelector `json:"cookies"`
	IdentityClaim   []string         `json:"identity_claim"`
	LifetimeSeconds int              `json:"lifetime_seconds"`
}

func scopedCookiePolicy(a Account, env Environment) (broker.Rule, []string, error) {
	rule := broker.Rule{ID: "identity.verify", URL: a.IdentityURL, Method: "GET", ReadOnly: true, Auth: true, Network: "public", MaxCalls: 1, MaxResponseBytes: 65536, Proxy: env.HTTPProxy}
	p := a.CookiePolicy
	if a.CredentialMode != scopedCookieMode || p == nil || env.Kind != "browser" || a.ExpectedIdentity == "" || len(a.ExpectedIdentity) > 256 || !contains(env.Origins, broker.Origin(a.IdentityURL)) || p.LifetimeSeconds < 1 || p.LifetimeSeconds > 600 || len(p.IdentityClaim) < 1 || len(p.IdentityClaim) > 8 {
		return rule, nil, errors.New("scoped-cookie account requires an explicit browser identity, cookie selection and 1..600 second lifetime")
	}
	for _, key := range p.IdentityClaim {
		if key == "" || len(key) > 128 || strings.ContainsAny(key, "\x00\r\n") {
			return rule, nil, errors.New("invalid identity claim path")
		}
	}
	u, err := url.Parse(a.IdentityURL)
	if err != nil {
		return rule, nil, errors.New("invalid scoped-cookie identity URL")
	}
	if u.Hostname() == "127.0.0.1" {
		rule.Network = "loopback"
	}
	if broker.Validate(rule) != nil {
		return rule, nil, errors.New("scoped-cookie identity requires fixed public HTTPS or explicit loopback GET")
	}
	if a.SignInURL != "" {
		sign, err := url.Parse(a.SignInURL)
		if err != nil || sign.User != nil || sign.Fragment != "" || broker.Origin(a.SignInURL) != broker.Origin(a.IdentityURL) {
			return rule, nil, errors.New("scoped-cookie sign-in must share the identity origin")
		}
	}
	placeholders := []broker.Cookie{}
	for _, c := range p.Cookies {
		placeholders = append(placeholders, broker.Cookie{Name: c.Name, Value: "policy-placeholder", Domain: c.Domain, Path: c.Path, Secure: u.Scheme == "https"})
	}
	if broker.ValidateCookies(broker.Origin(a.IdentityURL), placeholders) != nil {
		return rule, nil, errors.New("invalid scoped-cookie selectors")
	}
	endpoints := []string{a.IdentityURL}
	for _, r := range env.HTTPRules {
		if !r.Auth {
			continue
		}
		if r.Write != nil || !r.ReadOnly || broker.Origin(r.URL) != broker.Origin(a.IdentityURL) {
			return rule, nil, errors.New("scoped-cookie operations require same-origin read-only authority")
		}
		if !contains(endpoints, r.URL) {
			endpoints = append(endpoints, r.URL)
		}
	}
	for _, endpoint := range endpoints {
		if _, err := broker.CookieHeader(broker.Origin(a.IdentityURL), endpoint, placeholders, time.Now()); err != nil {
			return rule, nil, errors.New("identity or authenticated operation has no selected applicable cookie")
		}
	}
	for _, cookie := range placeholders {
		used := false
		for _, endpoint := range endpoints {
			if _, err := broker.CookieHeader(broker.Origin(a.IdentityURL), endpoint, []broker.Cookie{cookie}, time.Now()); err == nil {
				used = true
				break
			}
		}
		if !used {
			return rule, nil, errors.New("selected cookie has no declared identity or operation use")
		}
	}
	return rule, endpoints, nil
}

func scopedCookiePolicyHash(a Account, env Environment) string {
	raw, _ := json.Marshal(struct {
		Account, Environment, IdentityURL, ExpectedIdentity string
		Policy                                              *BrowserCookiePolicy
		Proxy                                               *broker.Proxy
		Rules                                               []broker.Rule
	}{a.ID, env.ID, a.IdentityURL, a.ExpectedIdentity, a.CookiePolicy, env.HTTPProxy, env.HTTPRules})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// Selection preserves browser metadata. Missing, partitioned, ambiguous or
// expired selected cookies fail closed; unrelated browser cookies are ignored.
func selectScopedCookies(a Account, env Environment, raw []byte, now time.Time) (SessionMaterial, error) {
	_, endpoints, err := scopedCookiePolicy(a, env)
	if err != nil {
		return SessionMaterial{}, err
	}
	var input struct {
		Cookies []struct {
			Name, Value, Domain, Path string
			Secure                    bool
			Expires                   float64
			PartitionKey              json.RawMessage
			PartitionKeyOpaque        bool
		}
	}
	if len(raw) > 1<<20 || json.Unmarshal(raw, &input) != nil || len(input.Cookies) > 4096 {
		return SessionMaterial{}, errors.New("needs-sign-in: browser cookie response invalid")
	}
	material := SessionMaterial{Origin: broker.Origin(a.IdentityURL), Expires: now.Add(time.Duration(a.CookiePolicy.LifetimeSeconds) * time.Second), AccountRevision: a.Revision, PolicySHA256: scopedCookiePolicyHash(a, env)}
	for _, selector := range a.CookiePolicy.Cookies {
		count := 0
		for _, c := range input.Cookies {
			if c.Name != selector.Name || c.Domain != selector.Domain || c.Path != selector.Path {
				continue
			}
			count++
			if len(c.PartitionKey) != 0 && string(c.PartitionKey) != "null" || c.PartitionKeyOpaque || strings.HasPrefix(material.Origin, "https:") && !c.Secure || c.Expires > 253402300799 {
				return SessionMaterial{}, errors.New("needs-sign-in: selected cookie context or transport unsupported")
			}
			cookie := broker.Cookie{Name: c.Name, Value: c.Value, Domain: c.Domain, Path: c.Path, Secure: c.Secure}
			if c.Expires > 0 {
				cookie.Expires = time.UnixMilli(int64(c.Expires * 1000)).UTC()
				if !cookie.Expires.After(now) {
					return SessionMaterial{}, errors.New("needs-sign-in: selected cookie expired")
				}
				if cookie.Expires.Before(material.Expires) {
					material.Expires = cookie.Expires
				}
			}
			material.Cookies = append(material.Cookies, cookie)
		}
		if count != 1 {
			return SessionMaterial{}, errors.New("needs-sign-in: selected cookie missing or ambiguous")
		}
	}
	if broker.ValidateCookies(material.Origin, material.Cookies) != nil {
		return SessionMaterial{}, errors.New("needs-sign-in: selected cookie metadata invalid")
	}
	for _, endpoint := range endpoints {
		if _, err := broker.CookieHeader(material.Origin, endpoint, material.Cookies, now); err != nil {
			return SessionMaterial{}, errors.New("needs-sign-in: selected cookie applicability invalid")
		}
	}
	return material, nil
}

func scopedCookieWorkflow(a Account, spec workflow.Spec) error {
	if a.CredentialMode == scopedCookieMode {
		matched := spec.Mode == "http" && spec.Transport == "broker" || spec.Mode == "interactive" && spec.Transport == "cua" || spec.Mode == "hybrid" && spec.Transport == "hybrid"
		if !matched || !spec.ReadOnly || !spec.RequiresAuth {
			return errors.New("scoped-cookie accounts require authenticated read-only broker, Cua or hybrid workflows")
		}
	}
	return nil
}

// Caller holds the capture mutex. Secret material is encrypted by Evidence;
// only an installed state transaction publishes its reference and login status.
func (s *Service) handoffScopedCookiesLocked(ctx context.Context, a Account, env Environment, run string, c *Capture) (SessionMaterial, error) {
	rule, endpoints, err := scopedCookiePolicy(a, env)
	if err != nil {
		return SessionMaterial{}, err
	}
	if c.Observer == nil || c.ctx.Err() != nil {
		return SessionMaterial{}, errors.New("browser cookie observer unavailable")
	}
	raw, err := c.Observer.CookiesForURLs(ctx, endpoints)
	if err != nil {
		return SessionMaterial{}, errors.New("needs-sign-in: browser cookie query unavailable")
	}
	material, err := selectScopedCookies(a, env, raw, time.Now().UTC())
	if err != nil {
		return SessionMaterial{}, err
	}
	identity, err := broker.VerifyScopedCookie(ctx, rule, material.Origin, material.Cookies, material.Expires, a.CookiePolicy.IdentityClaim)
	if err != nil {
		return SessionMaterial{}, err
	}
	if identity != a.ExpectedIdentity {
		return SessionMaterial{}, errors.New("needs-sign-in: wrong active account")
	}
	material.Identity = identity
	protected, _ := json.Marshal(material)
	event, err := s.Evidence.Append(evidence.Event{RunID: run, AccountID: a.ID, EnvironmentID: env.ID, Kind: "auth.handoff", Data: map[string]any{"credential_kind": scopedCookieMode, "identity": identity, "verified_by": "independent Go identity request with selected scoped cookies", "expires": material.Expires, "account_revision": a.Revision, "policy_sha256": material.PolicySHA256, "session_material": "protected; not exposed to agent tools"}}, protected)
	if err != nil {
		return SessionMaterial{}, errors.New("could not store protected scoped session")
	}
	ref := SessionRef{Kind: scopedCookieMode, VerifiedAt: time.Now().UTC(), RunID: run, Artifact: event.Artifact, Identity: identity, Expires: material.Expires, AccountRevision: a.Revision, PolicySHA256: material.PolicySHA256}
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil || c.ctx.Err() != nil || !material.Expires.After(time.Now()) || s.activityLocked(a.ID).blocked || s.state.Accounts[a.ID].Revision != a.Revision || s.captures[run] != c || s.state.Captures[run].State != "running" {
		return SessionMaterial{}, errors.New("account or capture authority changed during handoff")
	}
	staged := s.state
	staged.Sessions = maps.Clone(s.state.Sessions)
	staged.Sessions[a.ID] = ref
	if c.SiteLogin != nil {
		staged.SiteLogins = maps.Clone(s.state.SiteLogins)
		login := staged.SiteLogins[run]
		login.Attempt.Phase = "identity-verified"
		login.Updated = time.Now().UTC()
		staged.SiteLogins[run] = login
	}
	committed, err := s.commitStateLocked(staged)
	if !committed || err != nil {
		return SessionMaterial{}, errors.New("scoped session persistence uncertain; inspect account credential status before retrying")
	}
	c.SiteLogin = nil
	return material, nil
}

func (s *Service) scopedCookieSession(ctx context.Context, a Account, env Environment, ref SessionRef, material SessionMaterial) (SessionMaterial, error) {
	rule, _, err := scopedCookiePolicy(a, env)
	if err != nil || ref.Kind != scopedCookieMode || material.Bearer != "" || material.Cookie != "" || material.Origin != broker.Origin(a.IdentityURL) || ref.AccountRevision != a.Revision || material.AccountRevision != a.Revision || ref.PolicySHA256 != scopedCookiePolicyHash(a, env) || material.PolicySHA256 != ref.PolicySHA256 || !material.Expires.Equal(ref.Expires) || material.Identity != ref.Identity || len(material.Cookies) != len(a.CookiePolicy.Cookies) {
		return SessionMaterial{}, errors.New("needs-sign-in: scoped session binding invalid")
	}
	for i, c := range material.Cookies {
		selector := a.CookiePolicy.Cookies[i]
		if c.Name != selector.Name || c.Domain != selector.Domain || c.Path != selector.Path || !c.Expires.IsZero() && material.Expires.After(c.Expires) || strings.HasPrefix(material.Origin, "https:") && !c.Secure {
			return SessionMaterial{}, errors.New("needs-sign-in: scoped cookie selection changed")
		}
	}
	identity, err := broker.VerifyScopedCookie(ctx, rule, material.Origin, material.Cookies, material.Expires, a.CookiePolicy.IdentityClaim)
	if err != nil {
		return SessionMaterial{}, err
	}
	if identity != a.ExpectedIdentity || identity != material.Identity {
		return SessionMaterial{}, errors.New("needs-sign-in: account identity changed")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil || s.activityLocked(a.ID).blocked || s.state.Accounts[a.ID].Revision != a.Revision || s.state.Sessions[a.ID] != ref {
		return SessionMaterial{}, errors.New("needs-sign-in: scoped session authority changed during verification")
	}
	return material, nil
}
