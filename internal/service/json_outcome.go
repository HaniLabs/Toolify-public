package service

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/broker"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/interactive"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

// JSONOutcomePolicy binds a single broker operation and independent visible
// JSON observation to exact fixed and input-derived query parameters.
type JSONOutcomePolicy struct {
	Endpoint   string                  `json:"endpoint"`
	Operation  string                  `json:"operation"`
	FixedQuery map[string]string       `json:"fixed_query"`
	InputQuery map[string]string       `json:"input_query"` // query key -> input object key
	Projection interactive.JSONOutcome `json:"projection"`
}

func validateJSONOutcomeEnvironment(env Environment) error {
	p := env.JSONOutcome
	if p == nil {
		return nil
	}
	u, err := url.Parse(p.Endpoint)
	if err != nil {
		return errors.New("invalid JSON outcome endpoint")
	}
	ip := net.ParseIP(u.Hostname())
	if env.Kind != "browser" || env.LinkOutcome != nil || env.InteractivePolicy != nil || u.User != nil || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || (u.Scheme != "https" && !(u.Scheme == "http" && ip != nil && ip.IsLoopback())) || !contains(env.Origins, u.Scheme+"://"+u.Host) || len(p.Endpoint) > 2048 || len(p.Operation) == 0 || len(p.FixedQuery)+len(p.InputQuery) > 16 || len(p.InputQuery) < 1 {
		return errors.New("invalid JSON outcome authority")
	}
	if err = interactive.ValidateJSONOutcome(p.Projection); err != nil {
		return err
	}
	if len(env.HTTPRules) != 1 || env.HTTPRules[0].ID != p.Operation || env.HTTPRules[0].URL != p.Endpoint || env.HTTPRules[0].Method != "GET" || !env.HTTPRules[0].ReadOnly || env.HTTPRules[0].Auth || env.HTTPRules[0].MaxCalls != 1 {
		return errors.New("JSON outcome requires one fixed unauthenticated read-only GET")
	}
	seen := map[string]bool{}
	inputFields := map[string]bool{}
	for key, value := range p.FixedQuery {
		if key == "" || len(key) > 100 || len(value) > 4096 {
			return errors.New("invalid fixed JSON query")
		}
		seen[key] = true
	}
	for key, input := range p.InputQuery {
		if key == "" || len(key) > 100 || input == "" || len(input) > 100 || seen[key] || inputFields[input] {
			return errors.New("invalid input JSON query mapping")
		}
		seen[key] = true
		inputFields[input] = true
	}
	if len(seen) != len(env.HTTPRules[0].Query) {
		return errors.New("JSON query mapping must exactly cover broker query")
	}
	for key := range seen {
		if _, ok := env.HTTPRules[0].Query[key]; !ok {
			return errors.New("JSON query key missing from broker rule")
		}
	}
	return nil
}

func jsonOutcomePolicyHash(env Environment) string {
	raw, _ := json.Marshal(map[string]any{"environment_id": env.ID, "policy": env.JSONOutcome, "http_rules": env.HTTPRules, "origins": env.Origins, "proxy": env.HTTPProxy})
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

// boundJSONRules narrows the broker to exactly the caller's input and the
// immutable fixed query, avoiding query material in audit records.
func boundJSONRules(p *JSONOutcomePolicy, input json.RawMessage, rules []broker.Rule) ([]broker.Rule, error) {
	if p == nil || len(rules) != 1 || rules[0].ID != p.Operation {
		return nil, errors.New("JSON outcome broker authority unavailable")
	}
	// Reuse the strict duplicate-key parser before decoding the input object.
	wrapped, err := interactive.ProjectJSON(interactive.JSONOutcome{Fields: map[string]interactive.JSONField{"input": {Path: []string{}}}}, input)
	if err != nil {
		return nil, err
	}
	var envelope struct {
		Input map[string]json.RawMessage `json:"input"`
	}
	if json.Unmarshal(wrapped, &envelope) != nil || envelope.Input == nil || len(envelope.Input) != len(p.InputQuery) {
		return nil, errors.New("input must contain exactly the declared JSON query fields")
	}
	query := map[string]string{}
	for k, v := range p.FixedQuery {
		query[k] = v
	}
	for key, field := range p.InputQuery {
		raw, ok := envelope.Input[field]
		if !ok {
			return nil, errors.New("missing query input")
		}
		var value string
		if json.Unmarshal(raw, &value) != nil || value == "" || len(value) > 4096 {
			return nil, errors.New("query input must be nonempty bounded text")
		}
		query[key] = value
	}
	copyRule := rules[0]
	copyRule.Query = map[string]broker.Parameter{}
	for key, value := range query {
		original, ok := rules[0].Query[key]
		if !ok || len(value) > original.MaxBytes {
			return nil, errors.New("query exceeds original broker rule")
		}
		if original.Pattern != "" {
			matched, err := regexp.MatchString("^(?:"+original.Pattern+")$", value)
			if err != nil || !matched {
				return nil, errors.New("query violates original broker rule")
			}
		}
		copyRule.Query[key] = broker.Parameter{Required: true, MaxBytes: original.MaxBytes, Pattern: "^" + regexp.QuoteMeta(value) + "$"}
	}
	return []broker.Rule{copyRule}, nil
}

func matchJSONURL(p *JSONOutcomePolicy, raw string, input json.RawMessage, rules []broker.Rule) bool {
	bound, err := boundJSONRules(p, input, rules)
	if err != nil {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Fragment != "" {
		return false
	}
	base, err := url.Parse(p.Endpoint)
	if err != nil || u.Scheme != base.Scheme || u.Host != base.Host || u.EscapedPath() != base.EscapedPath() {
		return false
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil || len(q) != len(bound[0].Query) {
		return false
	}
	for key, rule := range bound[0].Query {
		v, ok := q[key]
		if !ok || len(v) != 1 {
			return false
		}
		yes, e := regexp.MatchString(rule.Pattern, v[0])
		if e != nil || !yes {
			return false
		}
	}
	return true
}

func (s *Service) matchStoredJSONOutcome(account string, env Environment, v workflow.Version, test workflow.Validation, rules []broker.Rule) bool {
	run, id, ok := strings.Cut(test.OutcomeEvidence, "/")
	if !ok || id == "" || env.JSONOutcome == nil {
		return false
	}
	for _, ref := range v.Spec.Evidence {
		if strings.HasPrefix(ref, run+"/") {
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
	if !found || event.EnvironmentID != env.ID || event.Kind != "action.end" || event.Data["tool"] != "get_browser_state" || event.Data["succeeded"] != true || event.Artifact == "" || event.Received.Before(record.Started) || time.Since(event.Received) > 15*time.Minute || event.Received.After(time.Now().Add(time.Minute)) {
		return false
	}
	raw, err := s.Evidence.Raw(account, run, event.Artifact)
	if err != nil || len(raw) > 2<<20 {
		return false
	}
	var snap struct {
		Target   string `json:"target_id"`
		Snapshot *struct {
			Complete *bool `json:"complete"`
		} `json:"snapshot"`
		Page struct {
			URL string `json:"url"`
		} `json:"page"`
		Content []struct {
			Name       *string `json:"name"`
			Frame      string  `json:"frame"`
			Visibility string  `json:"visibility"`
		} `json:"content_refs"`
	}
	if json.Unmarshal(raw, &snap) != nil || snap.Target != record.BrowserTargetID || snap.Snapshot == nil || snap.Snapshot.Complete == nil || !*snap.Snapshot.Complete || len(snap.Content) > 2048 || !matchJSONURL(env.JSONOutcome, snap.Page.URL, test.Input, rules) {
		return false
	}
	var candidate []byte
	matches := 0
	for _, node := range snap.Content {
		if node.Name != nil && node.Frame == "main" && node.Visibility == "in_viewport" && json.Valid([]byte(*node.Name)) {
			candidate = []byte(*node.Name)
			matches++
		}
	}
	if matches != 1 {
		return false
	}
	actual, err := interactive.ProjectJSON(env.JSONOutcome.Projection, candidate)
	return err == nil && equalJSON(actual, test.Expected)
}
