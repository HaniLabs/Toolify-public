package service

import (
	"errors"
	"sort"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

type Page struct {
	CanCreateAccount bool   `json:"can_create_account,omitempty"`
	Items            []any  `json:"items"`
	Next             string `json:"next_cursor,omitempty"`
}
type AccountSummary struct {
	ID               string   `json:"id"`
	EnvironmentID    string   `json:"environment_id"`
	State            string   `json:"state"`
	ExpectedIdentity string   `json:"expected_identity,omitempty"`
	Quiescing        bool     `json:"quiescing"`
	Operations       []string `json:"allowed_operations"`
}
type WorkSummary struct {
	ReleaseRevision uint64    `json:"release_revision,omitempty"`
	Selected        bool      `json:"selected,omitempty"`
	Sealed          bool      `json:"sealed,omitempty"`
	Supersedes      string    `json:"supersedes,omitempty"`
	ID              string    `json:"id"`
	Name            string    `json:"name,omitempty"`
	Description     string    `json:"description,omitempty"`
	State           string    `json:"state,omitempty"`
	VersionID       string    `json:"version_id,omitempty"`
	RunID           string    `json:"run_id,omitempty"`
	Created         time.Time `json:"created"`
	Updated         time.Time `json:"updated,omitempty"`
	Built           bool      `json:"built,omitempty"`
	Validated       bool      `json:"validated,omitempty"`
	RequiresAuth    bool      `json:"requires_auth,omitempty"`
	Mode            string    `json:"mode,omitempty"`
	Transport       string    `json:"transport,omitempty"`
}

func pageArguments(args map[string]any) (int, string, error) {
	var input struct {
		Limit int    `json:"limit"`
		After string `json:"after"`
	}
	if err := decode(args, &input); err != nil {
		return 0, "", err
	}
	if input.Limit == 0 {
		input.Limit = 50
	}
	if input.Limit < 1 || input.Limit > 100 || input.After != "" && !evidence.ValidID(input.After) {
		return 0, "", errors.New("limit must be 1..100 and after a returned identifier")
	}
	return input.Limit, input.After, nil
}
func (s *Service) listAccounts(principal string, args map[string]any) (Page, error) {
	limit, after, err := pageArguments(args)
	if err != nil {
		return Page{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ids := []string{}
	for id, a := range s.state.Accounts {
		if id > after && allowedOperation(a, principal, "account.get") && (a.State != "disconnected" || principal == "owner") {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	page := Page{Items: []any{}, CanCreateAccount: principal == "owner"}
	for i, id := range ids {
		if i == limit {
			page.Next = ids[i-1]
			break
		}
		a := s.state.Accounts[id]
		ops := effectiveOperations(a, principal)
		page.Items = append(page.Items, AccountSummary{ID: id, EnvironmentID: a.EnvironmentID, State: a.State, ExpectedIdentity: a.ExpectedIdentity, Quiescing: s.activityLocked(id).blocked, Operations: ops})
	}
	return page, nil
}
func (s *Service) listWork(account, op string, args map[string]any) (Page, error) {
	limit, after, err := pageArguments(args)
	if err != nil {
		return Page{}, err
	}
	rows := []WorkSummary{}
	if op == "workflow.list" {
		versions, more, err := s.Workflows.List(account, after, limit)
		if err != nil {
			return Page{}, err
		}
		page := Page{Items: []any{}, Next: more}
		for _, v := range versions {
			summary := versionSummary(v)
			s.mu.Lock()
			release := s.state.WorkflowReleases[releaseKey(account, v.Spec.Name)]
			s.mu.Unlock()
			summary.Selected = release.VersionID == v.ID
			if summary.Selected {
				summary.ReleaseRevision = release.Revision
			}
			page.Items = append(page.Items, summary)
		}
		return page, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch op {
	case "task.list":
		for id, t := range s.state.Tasks {
			if t.AccountID == account && id > after {
				rows = append(rows, WorkSummary{ID: id, Description: t.Description, State: t.State, RunID: t.RunID, Created: t.Created, Updated: t.Updated})
			}
		}
	case "job.list":
		for id, j := range s.state.Jobs {
			if j.AccountID == account && id > after {
				rows = append(rows, WorkSummary{ID: id, VersionID: j.VersionID, State: j.State, RunID: j.CaptureRunID, Created: j.Created, Updated: j.Updated})
			}
		}
	default:
		return Page{}, errors.New("unsupported listing")
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].ID < rows[j].ID })
	page := Page{Items: []any{}}
	for i, r := range rows {
		if i == limit {
			page.Next = rows[i-1].ID
			break
		}
		page.Items = append(page.Items, r)
	}
	return page, nil
}
func versionSummary(v workflow.Version) WorkSummary {
	return WorkSummary{Sealed: !v.SealedAt.IsZero(), Supersedes: v.Spec.Supersedes, ID: v.ID, Name: v.Spec.Name, Description: v.Spec.Description, Built: v.Built, Validated: v.Validated, RequiresAuth: v.Spec.RequiresAuth, Mode: v.Spec.Mode, Transport: v.Spec.Transport, Created: v.Created}
}

func effectiveOperations(a Account, principal string) []string {
	ops := []string{}
	for _, op := range OperationNames() {
		if ownerOperation(op) && principal != "owner" {
			continue
		}
		if allowedOperation(a, principal, op) || op == "account.list" && allowedOperation(a, principal, "account.get") {
			ops = append(ops, op)
		}
	}
	return ops
}
