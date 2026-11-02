package service

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/url"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/broker"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

func bearerIdentityClaim(a Account) []string {
	if a.BearerIdentityClaim == nil {
		return []string{"identity"}
	}
	return a.BearerIdentityClaim
}

func bearerIdentityRule(a Account, env Environment) (broker.Rule, error) {
	r := broker.Rule{ID: "identity.verify", URL: a.IdentityURL, Method: "GET", ReadOnly: true, Auth: true, Network: "public", MaxCalls: 1, MaxResponseBytes: 65536, Proxy: env.HTTPProxy}
	if !broker.ValidIdentityClaim(bearerIdentityClaim(a)) {
		return r, errors.New("invalid bearer identity claim path")
	}
	u, err := url.Parse(a.IdentityURL)
	if err != nil || a.CredentialMode != "bearer" || env.Kind != "browser" || a.ExpectedIdentity == "" || len(a.ExpectedIdentity) > 256 || !contains(env.Origins, broker.Origin(a.IdentityURL)) {
		return r, errors.New("bearer account requires an exact identity contract within its browser environment origins")
	}
	if u.Hostname() == "127.0.0.1" {
		r.Network = "loopback"
	}
	if err := broker.Validate(r); err != nil {
		return r, errors.New("bearer identity URL requires public HTTPS or explicit 127.0.0.1 fixture policy")
	}
	return r, nil
}

func (s *Service) credentialStatus(a Account) any {
	s.mu.Lock()
	ref, exists := s.state.Sessions[a.ID]
	s.mu.Unlock()
	state := "absent"
	if exists && (ref.Kind == "bearer" || ref.Kind == scopedCookieMode) {
		state = "stored"
		if ref.Kind == scopedCookieMode && ref.AccountRevision != a.Revision {
			state = "requires-new-handoff"
		}
		if !ref.Expires.After(time.Now()) {
			state = "expired"
		}
	}
	return map[string]any{"account_id": a.ID, "credential_mode": a.CredentialMode, "state": state, "account_revision": a.Revision, "reference": ref, "verification": "stored metadata only; provider identity is rechecked before every validation/run; clear with account.session.clear"}
}

// The importing call holds the account admission and provenance read lock.
// Rotation is allowed only when other work is idle. Waiting read-only sign-in
// jobs remain intact for explicit job.continue; no operation is replayed here.
func (s *Service) importCredential(ctx context.Context, principal string, a Account, env Environment, args map[string]any) (any, error) {
	if principal != "owner" {
		return nil, errors.New("owner required")
	}
	for key := range args {
		if !contains([]string{"account_id", "expected_revision", "secret", "expires_in_seconds"}, key) {
			return nil, errors.New("unsupported credential import field")
		}
	}
	var input struct {
		Secret   string  `json:"secret"`
		Revision *uint64 `json:"expected_revision"`
		Lifetime int     `json:"expires_in_seconds"`
	}
	if decode(args, &input) != nil || !broker.ValidBearer(input.Secret) || input.Revision == nil || input.Lifetime < 1 || input.Lifetime > maxTokenLifetime {
		return nil, errors.New("credential import requires a 16..4096 byte bearer token, expected_revision and 1..7776000 second lifetime; use private-file CLI")
	}
	rule, err := bearerIdentityRule(a, env)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	g := s.activityLocked(a.ID)
	current := s.state.Accounts[a.ID]
	busy := g.blocked || len(g.calls) != 1 || s.leases[env.ID] != "" || s.environmentCleanupPendingLocked(env.ID)
	for _, j := range s.state.Jobs {
		if j.AccountID == a.ID && contains([]string{"queued", "running", "needs-approval", "needs-reconciliation"}, j.State) {
			busy = true
		}
	}
	if busy || current.Revision != *input.Revision || current.Revision == ^uint64(0) {
		s.mu.Unlock()
		return nil, errors.New("credential import requires an idle account and current expected_revision")
	}
	g.blocked = true
	s.mu.Unlock()
	defer func() { s.mu.Lock(); g.blocked = false; s.mu.Unlock() }()
	identity, err := broker.VerifyBearerAt(ctx, rule, input.Secret, bearerIdentityClaim(a))
	if err != nil {
		return nil, err
	}
	if identity != a.ExpectedIdentity {
		return nil, errors.New("needs-sign-in: wrong bearer account identity")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	material := SessionMaterial{Bearer: input.Secret, Origin: broker.Origin(a.IdentityURL), Identity: identity, Expires: now.Add(time.Duration(input.Lifetime) * time.Second)}
	raw, _ := json.Marshal(material)
	run := evidence.ID()
	event, err := s.Evidence.Append(evidence.Event{RunID: run, AccountID: a.ID, EnvironmentID: env.ID, Kind: "auth.handoff", Data: map[string]any{"credential_kind": "bearer", "identity": identity, "verified_by": "independent fixed-URL Go bearer identity request", "expires": material.Expires, "session_material": "protected; not exposed to agent tools"}}, raw)
	if err != nil {
		return nil, errors.New("could not store protected credential")
	}
	ref := SessionRef{Kind: "bearer", VerifiedAt: now, RunID: run, Artifact: event.Artifact, Identity: identity, Expires: material.Expires}
	s.mu.Lock()
	staged := s.state
	staged.Sessions = maps.Clone(s.state.Sessions)
	staged.Accounts = maps.Clone(s.state.Accounts)
	a = current
	a.Revision++
	a.Updated = now
	staged.Accounts[a.ID] = a
	staged.Sessions[a.ID] = ref
	committed, err := s.commitStateLocked(staged)
	s.mu.Unlock()
	if !committed {
		cleanup := s.Evidence.DeleteRun(a.ID, run)
		return nil, errors.Join(err, cleanup)
	}
	// A post-rename durability error must retain the installed reference. Older
	// credential material is no longer executable; remove it from the journal.
	cleanup := s.Evidence.ForgetHandoffsExcept(a.ID, ref.Artifact)
	if err != nil || cleanup != nil {
		return nil, errors.New("credential replacement installed; durability or retired-material cleanup failed; inspect credential status before retrying")
	}
	return s.credentialStatus(a), nil
}
