package service

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"maps"
	"sort"
	"strings"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

const managedTokenPrefix = "wfp_"
const maxTokenLifetime = 90 * 24 * 60 * 60

type PrincipalToken struct {
	ID        string     `json:"id"`
	Principal string     `json:"principal"`
	Label     string     `json:"label"`
	Created   time.Time  `json:"created"`
	Expires   time.Time  `json:"expires"`
	Revoked   *time.Time `json:"revoked,omitempty"`
	Digest    string     `json:"digest"`
}
type TokenSummary struct {
	ID        string     `json:"id"`
	Principal string     `json:"principal"`
	Label     string     `json:"label"`
	Created   time.Time  `json:"created"`
	Expires   time.Time  `json:"expires"`
	Revoked   *time.Time `json:"revoked,omitempty"`
	State     string     `json:"state"`
}

func tokenSummary(t PrincipalToken, now time.Time) TokenSummary {
	state := "active"
	if !now.Before(t.Expires) {
		state = "expired"
	}
	if t.Revoked != nil {
		state = "revoked"
	}
	return TokenSummary{t.ID, t.Principal, t.Label, t.Created, t.Expires, t.Revoked, state}
}
func tokenDigest(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}
func (s *Service) validateTokens() error {
	if s.state.PrincipalTokens == nil {
		s.state.PrincipalTokens = map[string]PrincipalToken{}
	}
	for id, t := range s.state.PrincipalTokens {
		digest, err := hex.DecodeString(t.Digest)
		if err != nil || len(digest) != 32 || len(id) != 32 || !evidence.ValidID(id) || id != t.ID || !evidence.ValidID(t.Principal) || t.Principal == "owner" || t.Created.IsZero() || !t.Expires.After(t.Created) || t.Expires.Sub(t.Created) > maxTokenLifetime*time.Second {
			return errors.New("invalid managed principal token record")
		}
	}
	return nil
}

// A revoked/expired managed token never falls back to the legacy startup map.
func (s *Service) managedPrincipal(token string) string {
	parts := strings.Split(token, "_")
	if len(parts) != 3 || parts[0] != "wfp" || len(parts[1]) != 32 || len(parts[2]) != 64 {
		return ""
	}
	digest := tokenDigest(token)
	s.mu.Lock()
	defer s.mu.Unlock()
	record, exists := s.state.PrincipalTokens[parts[1]]
	if !exists || record.Revoked != nil || !time.Now().Before(record.Expires) || record.Principal == "owner" || subtle.ConstantTimeCompare([]byte(record.Digest), []byte(digest)) != 1 {
		return ""
	}
	return record.Principal
}
func (s *Service) principalToken(principal, op string, args map[string]any) (any, error) {
	if principal != "owner" {
		return nil, errors.New("owner required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	switch op {
	case "principal.token.create":
		for key := range args {
			if key != "principal" && key != "label" && key != "expires_in_seconds" {
				return nil, errors.New("unsupported token creation field")
			}
		}
		var input struct {
			Principal string `json:"principal"`
			Label     string `json:"label"`
			Lifetime  *int   `json:"expires_in_seconds"`
		}
		if err := decode(args, &input); err != nil {
			return nil, err
		}
		if !evidence.ValidID(input.Principal) || input.Principal == "owner" || len(input.Label) > 256 {
			return nil, errors.New("valid non-owner principal and label of at most 256 bytes required")
		}
		if _, present := args["expires_in_seconds"]; present && input.Lifetime == nil {
			return nil, errors.New("token lifetime must be an integer")
		}
		lifetime := 24 * 60 * 60
		if input.Lifetime != nil {
			lifetime = *input.Lifetime
		}
		if lifetime < 1 || lifetime > maxTokenLifetime {
			return nil, errors.New("token lifetime must be 1..7776000 seconds")
		}
		// Retired records may be reclaimed at capacity; they are never accepted again.
		staged := s.state
		staged.PrincipalTokens = maps.Clone(s.state.PrincipalTokens)
		if len(staged.PrincipalTokens) >= 4096 {
			for id, t := range staged.PrincipalTokens {
				if t.Revoked != nil || !now.Before(t.Expires) {
					delete(staged.PrincipalTokens, id)
				}
			}
		}
		if len(staged.PrincipalTokens) >= 4096 {
			return nil, errors.New("managed token capacity reached; revoke an unused token")
		}
		id := evidence.ID()
		if _, exists := staged.PrincipalTokens[id]; exists {
			return nil, errors.New("token identifier collision; retry creation")
		}
		secret := make([]byte, 32)
		if _, err := rand.Read(secret); err != nil {
			return nil, err
		}
		token := managedTokenPrefix + id + "_" + hex.EncodeToString(secret)
		record := PrincipalToken{ID: id, Principal: input.Principal, Label: input.Label, Created: now, Expires: now.Add(time.Duration(lifetime) * time.Second), Digest: tokenDigest(token)}
		staged.PrincipalTokens[id] = record
		if _, err := s.commitStateLocked(staged); err != nil {
			return nil, err
		}
		return map[string]any{"token": token, "metadata": tokenSummary(record, now), "disclosure": "returned once; use the private-file CLI; no account access is granted by issuance"}, nil
	case "principal.token.list":
		limit, after, err := pageArguments(args)
		if err != nil {
			return nil, err
		}
		ids := []string{}
		for id := range s.state.PrincipalTokens {
			if id > after {
				ids = append(ids, id)
			}
		}
		sort.Strings(ids)
		page := Page{Items: []any{}}
		for i, id := range ids {
			if i == limit {
				page.Next = ids[i-1]
				break
			}
			page.Items = append(page.Items, tokenSummary(s.state.PrincipalTokens[id], now))
		}
		return page, nil
	case "principal.token.revoke":
		id := stringArg(args, "token_id")
		record, exists := s.state.PrincipalTokens[id]
		if !exists {
			return nil, errors.New("managed token unavailable")
		}
		if record.Revoked != nil {
			return tokenSummary(record, now), nil
		}
		record.Revoked = &now
		staged := s.state
		staged.PrincipalTokens = maps.Clone(s.state.PrincipalTokens)
		staged.PrincipalTokens[id] = record
		if _, err := s.commitStateLocked(staged); err != nil {
			return nil, err
		}
		return tokenSummary(record, now), nil
	}
	return nil, errors.New("unsupported token operation")
}
