package service

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/collector"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

// LinkOutcomePolicy is an owner-declared structural DOM projection. It does not
// attest visual order, occlusion, or correctness of a site's content.
type LinkOutcomePolicy struct {
	PageURL   string `json:"page_url"`
	Attribute string `json:"attribute"`
	Value     string `json:"value"`
	Count     int    `json:"count"`
}

func validateLinkOutcome(env Environment) error {
	p := env.LinkOutcome
	if p == nil {
		return nil
	}
	u, err := url.Parse(p.PageURL)
	if env.Kind != "browser" || err != nil || u.User != nil || u.Host == "" || u.Fragment != "" || !contains(env.Origins, u.Scheme+"://"+u.Host) || len(p.PageURL) > 2048 || len(p.Attribute) < 1 || len(p.Attribute) > 100 || len(p.Value) < 1 || len(p.Value) > 200 || p.Count < 1 || p.Count > 20 || env.InteractivePolicy != nil {
		return errors.New("link_outcome requires a bounded browser page and independent structural projection")
	}
	return nil
}

// Caller holds capture.mu. Snapshot and page binding are coordinator-owned.
// DOM order is not asserted to be visual order or unobscured.
func (s *Service) observeBrowserLinks(ctx context.Context, account string, env Environment, c *Capture) (any, error) {
	if env.LinkOutcome == nil || c.Browser == nil || c.Observer == nil || c.WorkflowOwner != "" || c.TaskID != "" {
		return nil, errors.New("standalone browser link policy required")
	}
	limit := c.ActionLimit
	if limit == 0 {
		limit = 100
	}
	if c.Actions >= limit {
		return nil, errors.New("capture action budget exhausted")
	}
	c.Actions++
	stop := context.AfterFunc(ctx, c.cancel)
	defer stop()
	// A Cua observation mints new refs. Do not retain older snapshot authority.
	c.LastSnapshot = ""
	snapshot, err := c.Browser.Call("get_browser_state", map[string]any{"snapshot_format": "semantic_v2"})
	if err != nil {
		return nil, err
	}
	rawState, err := json.Marshal(snapshot)
	if err != nil {
		return nil, err
	}
	var state struct {
		Target string `json:"target_id"`
		Page   struct {
			URL string `json:"url"`
		} `json:"page"`
	}
	if json.Unmarshal(rawState, &state) != nil || state.Target != c.Browser.TargetID || state.Page.URL != env.LinkOutcome.PageURL {
		return nil, errors.New("browser page or target does not match link outcome policy")
	}
	raw, err := c.Observer.DOMSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	links, err := collector.ProjectDOMLinks(raw, env.LinkOutcome.PageURL, env.LinkOutcome.Attribute, env.LinkOutcome.Value, env.LinkOutcome.Count)
	if err != nil {
		return nil, err
	}
	event, err := s.Evidence.Append(evidence.Event{RunID: c.Scope.RunID, AccountID: account, EnvironmentID: env.ID, Kind: "browser.link_outcome", TargetID: c.Browser.TargetID, ProcessID: c.Scope.ProcessID, Data: map[string]any{"method": "dom_structural", "cdp_target_id": c.Observer.TargetID}}, raw)
	if err != nil {
		return nil, err
	}
	return map[string]any{"evidence_ref": c.Scope.RunID + "/" + event.ID, "result": links, "method": "dom_structural", "limitation": "DOM order and rendered layout do not prove visual order or lack of occlusion"}, nil
}

func (s *Service) matchStoredLinkOutcome(account string, env Environment, v workflow.Version, ref string, expected json.RawMessage) bool {
	run, id, ok := strings.Cut(ref, "/")
	if !ok || id == "" || env.LinkOutcome == nil {
		return false
	}
	for _, discovery := range v.Spec.Evidence {
		if strings.HasPrefix(discovery, run+"/") {
			return false
		}
	}
	s.mu.Lock()
	record, found := s.state.Captures[run]
	s.mu.Unlock()
	if !found || record.RunID != run || record.AccountID != account || record.EnvironmentID != env.ID || record.State != "completed" || record.cleanupUnresolved() || record.BrowserTargetID == "" || !record.Started.After(v.Created) {
		return false
	}
	event, found := s.findEvent(account, run, id)
	if !found || event.Kind != "browser.link_outcome" || event.Data["method"] != "dom_structural" || event.EnvironmentID != env.ID || event.TargetID != record.BrowserTargetID || event.Artifact == "" || event.Received.Before(record.Started) || event.Received.Before(v.Created) || time.Since(event.Received) > 15*time.Minute || event.Received.After(time.Now().Add(time.Minute)) {
		return false
	}
	raw, err := s.Evidence.Raw(account, run, event.Artifact)
	if err != nil {
		return false
	}
	items, err := collector.ProjectDOMLinks(raw, env.LinkOutcome.PageURL, env.LinkOutcome.Attribute, env.LinkOutcome.Value, env.LinkOutcome.Count)
	if err != nil {
		return false
	}
	actual, err := json.Marshal(items)
	return err == nil && equalJSON(actual, expected)
}
