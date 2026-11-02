package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"math"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

type WorkflowRelease struct {
	AccountID         string    `json:"account_id"`
	Name              string    `json:"workflow_name"`
	VersionID         string    `json:"version_id"`
	PreviousVersionID string    `json:"previous_version_id,omitempty"`
	Revision          uint64    `json:"revision"`
	VersionSHA256     string    `json:"version_sha256"`
	Updated           time.Time `json:"updated"`
	Principal         string    `json:"principal"`
}

func releaseDigest(v workflow.Version) string {
	raw, _ := json.Marshal(v)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
func releaseKey(account, name string) string { return account + "/" + name }
func (s *Service) resolveWorkflow(account, name string) (WorkflowRelease, error) {
	if !evidence.ValidID(name) {
		return WorkflowRelease{}, errors.New("valid workflow_name required")
	}
	s.mu.Lock()
	release, ok := s.state.WorkflowReleases[releaseKey(account, name)]
	s.mu.Unlock()
	if !ok {
		return WorkflowRelease{}, errors.New("workflow has no selected release in account scope")
	}
	v, err := s.Workflows.Get(release.VersionID)
	if err != nil || v.Spec.AccountID != account || v.Spec.Name != name || !v.Built || !v.Validated || v.SealedAt.IsZero() || release.VersionSHA256 != releaseDigest(v) {
		return WorkflowRelease{}, errors.New("selected release metadata is unavailable or changed")
	}
	return release, nil
}

// Caller holds workflowLifecycle, preventing a public build or multi-case
// validation from interleaving with selection. Async write validation is checked
// separately; its manager record mutation is also serialized with sealing.
func (s *Service) promoteWorkflow(ctx context.Context, principal string, a Account, env Environment, args map[string]any) (WorkflowRelease, error) {
	if principal != "owner" {
		return WorkflowRelease{}, errors.New("owner required for workflow promotion")
	}
	var input struct {
		VersionID string  `json:"version_id"`
		Expected  *uint64 `json:"expected_revision"`
	}
	if err := decode(args, &input); err != nil {
		return WorkflowRelease{}, err
	}
	if input.Expected == nil {
		return WorkflowRelease{}, errors.New("expected_revision required; use 0 for first promotion")
	}
	v, err := s.Workflows.Get(input.VersionID)
	if err != nil || v.Spec.AccountID != a.ID {
		return WorkflowRelease{}, errors.New("workflow unavailable in account scope")
	}
	if _, err = authorizedWorkflowRules(a, env, principal, v.Spec); err != nil {
		return WorkflowRelease{}, err
	}
	key := releaseKey(a.ID, v.Spec.Name)
	check := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if s.activityLocked(a.ID).blocked || s.state.Accounts[a.ID].State != "active" {
			return errors.New("account authority changed during promotion")
		}
		if s.state.WorkflowReleases[key].Revision != *input.Expected {
			return errors.New("release revision changed; resolve current release before retrying")
		}
		if *input.Expected == math.MaxUint64 {
			return errors.New("release revision exhausted")
		}
		for _, j := range s.state.Jobs {
			if j.AccountID == a.ID && j.VersionID == v.ID && j.Validation != nil && !contains([]string{"completed", "failed", "canceled", "reconciled"}, j.State) {
				return errors.New("workflow has unfinished validation jobs")
			}
		}
		return nil
	}
	s.mu.Lock()
	err = check()
	s.mu.Unlock()
	if err != nil {
		return WorkflowRelease{}, err
	}
	sealed, err := s.Workflows.Seal(v.ID)
	if err != nil {
		return WorkflowRelease{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err = check(); err != nil {
		return WorkflowRelease{}, err
	}
	previous := s.state.WorkflowReleases[key]
	release := WorkflowRelease{AccountID: a.ID, Name: sealed.Spec.Name, VersionID: sealed.ID, PreviousVersionID: previous.VersionID, Revision: previous.Revision + 1, VersionSHA256: releaseDigest(sealed), Updated: time.Now().UTC(), Principal: principal}
	staged := s.state
	staged.WorkflowReleases = maps.Clone(s.state.WorkflowReleases)
	if staged.WorkflowReleases == nil {
		staged.WorkflowReleases = map[string]WorkflowRelease{}
	}
	staged.WorkflowReleases[key] = release
	_, err = s.commitStateLocked(staged)
	return release, err
}
