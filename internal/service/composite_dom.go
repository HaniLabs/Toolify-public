package service

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/collector"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/interactive"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/jsonvalue"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

// compositeDOMAssertion binds an output string to one admitted input string
// or to an immutable constant. It makes no assertion about provider accuracy.
type compositeDOMAssertion struct {
	Field       string
	InputField  string
	Constant    *string
	ArrayLength *int
}

func (s *Service) requireCompositeDiscovery(account string, env Environment, spec workflow.Spec) error {
	for _, ref := range spec.Evidence {
		run, id, ok := strings.Cut(ref, "/")
		if !ok || run == "" || id == "" {
			continue
		}
		s.mu.Lock()
		record, found := s.state.Captures[run]
		s.mu.Unlock()
		if !found || record.AccountID != account || record.EnvironmentID != env.ID || record.State != "completed" || record.cleanupUnresolved() || record.BrowserTargetID == "" {
			continue
		}
		event, found := s.findEvent(account, run, id)
		if found && event.Kind == "browser.composite_json" && event.AccountID == account && event.EnvironmentID == env.ID && event.TargetID == record.BrowserTargetID && event.ProcessID == record.ProcessID && record.ProcessID > 0 && event.Data["method"] == "dom_structural" && event.Data["cdp_target_id"] != nil && event.Data["cdp_target_id"] != "" && event.Artifact != "" && !event.Received.Before(record.Started) {
			if _, err := s.Evidence.Raw(account, run, event.Artifact); err == nil {
				return nil
			}
		}
	}
	return errors.New("composite workflow requires completed protected DOM discovery evidence")
}

// compositeDOMContract is deliberately independent of API registration. It
// does not grant access by itself; callers must establish the approved immutable
// policy, operation grant, ownership and input before invoking these helpers.
type compositeDOMContract struct {
	Query      interactive.CompositeQueryTemplate
	Projection interactive.JSONOutcome
	Assertions []compositeDOMAssertion
}

func compositeDOMPolicy(env Environment) (compositeDOMContract, error) {
	if env.InteractivePolicy == nil || env.InteractivePolicy.CompositePage == nil {
		return compositeDOMContract{}, errors.New("composite browser policy required")
	}
	p := env.InteractivePolicy.CompositePage
	contract := compositeDOMContract{Query: p.Query, Projection: p.Projection}
	for _, assertion := range p.Assertions {
		contract.Assertions = append(contract.Assertions, compositeDOMAssertion{Field: assertion.Field, InputField: assertion.InputField, Constant: assertion.Constant, ArrayLength: assertion.ArrayLength})
	}
	return contract, nil
}

func projectCompositeDOM(raw json.RawMessage, input json.RawMessage, origins []string, contract compositeDOMContract) (json.RawMessage, error) {
	bound, err := interactive.BindCompositeQuery(contract.Query, input, origins)
	if err != nil {
		return nil, err
	}
	source, err := collector.ProjectDOMJSON(raw, bound.URL)
	if err != nil {
		return nil, err
	}
	projected, err := interactive.ProjectJSON(contract.Projection, source)
	if err != nil {
		return nil, err
	}
	inValue, err := jsonvalue.Decode(input)
	if err != nil {
		return nil, err
	}
	in, ok := inValue.(map[string]any)
	if !ok {
		return nil, errors.New("composite input must be an object")
	}
	outValue, err := jsonvalue.Decode(projected)
	if err != nil {
		return nil, err
	}
	out, ok := outValue.(map[string]any)
	if !ok || len(contract.Assertions) == 0 || len(contract.Assertions) > 32 {
		return nil, errors.New("bounded composite assertions required")
	}
	seenFields, seenInputs := map[string]bool{}, map[string]bool{}
	for _, assertion := range contract.Assertions {
		choice := 0
		if assertion.InputField != "" {
			choice++
		}
		if assertion.Constant != nil {
			choice++
		}
		if assertion.ArrayLength != nil {
			choice++
		}
		if assertion.Field == "" || seenFields[assertion.Field] || choice != 1 {
			return nil, errors.New("invalid composite assertion")
		}
		seenFields[assertion.Field] = true
		if assertion.ArrayLength != nil {
			array, ok := out[assertion.Field].([]any)
			if !ok || *assertion.ArrayLength < 0 || *assertion.ArrayLength > 100 || len(array) != *assertion.ArrayLength {
				return nil, errors.New("composite array length mismatch")
			}
			continue
		}
		actual, ok := out[assertion.Field].(string)
		if !ok {
			return nil, errors.New("asserted projection field must be a string")
		}
		var expected string
		if assertion.Constant != nil {
			expected = *assertion.Constant
			if len(expected) > 256 {
				return nil, errors.New("composite assertion constant exceeds limit")
			}
		} else {
			if _, declared := contract.Query.Fields[assertion.InputField]; !declared {
				return nil, errors.New("composite assertion input is not declared")
			}
			expected, ok = in[assertion.InputField].(string)
			if !ok {
				return nil, errors.New("asserted input must be a string")
			}
			seenInputs[assertion.InputField] = true
		}
		if actual != expected {
			return nil, errors.New("composite response assertion mismatch")
		}
	}
	if len(seenInputs) != len(contract.Query.Fields) {
		return nil, errors.New("each composite input requires a response assertion")
	}
	return projected, nil
}

// observeCompositeDOM is called with c.mu held. It observes one already-bound
// browser page, never uses page scripts, and stores the protected raw DOM.
// The two Cua state reads bind the target and URL immediately before and after
// CDP capture, but cannot make page changes atomic. Rendered structural data
// does not prove visual unobscuredness, HTTP status, or provider truth.
func (s *Service) observeCompositeDOM(ctx context.Context, account string, env Environment, c *Capture, owner string, input json.RawMessage, contract compositeDOMContract) (any, error) {
	if c == nil || c.Browser == nil || c.Observer == nil || c.Observer.TargetID == "" || c.Observer.TargetType != "page" || c.Scope.AccountID != account || c.Scope.EnvironmentID != env.ID || c.TaskID != "" || !(c.WorkflowOwner == "" && owner == "operator" || c.WorkflowOwner != "" && c.WorkflowOwner == owner) {
		return nil, errors.New("matching owned browser capture required")
	}
	bound, err := interactive.BindCompositeQuery(contract.Query, input, env.Origins)
	if err != nil {
		return nil, err
	}
	limit := c.ActionLimit
	if limit == 0 {
		limit = 100
	}
	if c.Actions >= limit {
		return nil, errors.New("capture action budget exhausted")
	}
	c.Actions++
	if c.cancel != nil {
		stop := context.AfterFunc(ctx, c.cancel)
		defer stop()
	}
	c.LastSnapshot = ""
	check := func() error {
		state, e := c.Browser.Call("get_browser_state", map[string]any{"snapshot_format": "semantic_v2"})
		if e != nil {
			return e
		}
		b, e := json.Marshal(state)
		if e != nil {
			return e
		}
		var snapshot struct {
			Target string `json:"target_id"`
			Page   struct {
				URL string `json:"url"`
			} `json:"page"`
		}
		if json.Unmarshal(b, &snapshot) != nil || snapshot.Target != c.Browser.TargetID || snapshot.Page.URL != bound.URL || !interactive.MatchesCompositeQuery(contract.Query, input, env.Origins, snapshot.Page.URL) {
			return errors.New("browser target or composite page mismatch")
		}
		return nil
	}
	if err = check(); err != nil {
		return nil, err
	}
	raw, err := c.Observer.DOMSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	projected, err := projectCompositeDOM(raw, input, env.Origins, contract)
	if err != nil {
		return nil, err
	}
	if err = check(); err != nil {
		return nil, err
	}
	event, err := s.Evidence.Append(evidence.Event{RunID: c.Scope.RunID, AccountID: account, EnvironmentID: env.ID, Kind: "browser.composite_json", TargetID: c.Browser.TargetID, ProcessID: c.Scope.ProcessID, Data: map[string]any{"method": "dom_structural", "cdp_target_id": c.Observer.TargetID}}, raw)
	if err != nil {
		return nil, err
	}
	return map[string]any{"evidence_ref": c.Scope.RunID + "/" + event.ID, "result": json.RawMessage(projected), "method": "dom_structural", "limitation": "rendered DOM does not prove visual unobscuredness, HTTP status, or provider accuracy"}, nil
}

// Caller must hold c.mu, establish active capture ownership and bind minTime to
// the workflow version creation. This rereads protected originals; event data,
// supplied expected output and Go output never substitute for the raw DOM.
func (s *Service) matchCompositeDOM(account string, env Environment, c *Capture, ref string, input, expected json.RawMessage, minTime time.Time, contract compositeDOMContract) bool {
	run, id, ok := strings.Cut(ref, "/")
	if !ok || id == "" || c == nil || c.Browser == nil || c.Observer == nil || c.Observer.TargetID == "" || c.Observer.TargetType != "page" || run != c.Scope.RunID || c.Scope.AccountID != account || c.Scope.EnvironmentID != env.ID || c.Browser.TargetID == "" || !json.Valid(expected) {
		return false
	}
	s.mu.Lock()
	record, found := s.state.Captures[run]
	s.mu.Unlock()
	if !found || record.RunID != run || record.AccountID != account || record.EnvironmentID != env.ID || record.State != "running" || record.BrowserTargetID != c.Browser.TargetID || record.ProcessID <= 0 || record.ProcessID != c.Scope.ProcessID || !record.Started.After(minTime) {
		return false
	}
	event, found := s.findEvent(account, run, id)
	if !found || event.RunID != run || event.AccountID != account || event.Kind != "browser.composite_json" || event.Data["method"] != "dom_structural" || event.Data["cdp_target_id"] != c.Observer.TargetID || event.ProcessID != c.Scope.ProcessID || event.EnvironmentID != env.ID || event.TargetID != c.Browser.TargetID || event.Artifact == "" || event.Received.Before(record.Started) || !event.Received.After(minTime) || time.Since(event.Received) > 15*time.Minute || event.Received.After(time.Now().Add(time.Minute)) {
		return false
	}
	raw, err := s.Evidence.Raw(account, run, event.Artifact)
	if err != nil {
		return false
	}
	actual, err := projectCompositeDOM(raw, input, env.Origins, contract)
	return err == nil && equalJSON(actual, expected)
}
