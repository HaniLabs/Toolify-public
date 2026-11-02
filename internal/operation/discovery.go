// Package operation proposes evidence-backed candidates, never verified causality or code.
package operation

import (
	"net/url"
	"sort"
	"strings"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

type Candidate struct {
	Fields             []Field             `json:"observed_fields,omitempty"`
	Method             string              `json:"method"`
	Endpoint           string              `json:"endpoint"`
	Status             string              `json:"status"`
	Evidence           []string            `json:"evidence"`
	ActionIDs          []string            `json:"action_ids"`
	Parameters         map[string][]string `json:"observed_parameters"`
	VariableParameters []string            `json:"variable_parameters"`
	Prerequisites      []string            `json:"unverified_prerequisites"`
	Interface          string              `json:"suggested_interface"`
	Reason             string              `json:"reason"`
}

func Discover(events []evidence.Event) []Candidate { return Analyze(events).Candidates }
func discover(events []evidence.Event, omitted map[string]int) []Candidate {
	groups := map[string]*Candidate{}
	for _, e := range events {
		if e.Kind != "Network.requestWillBeSent" {
			continue
		}
		resource, _ := e.Data["resource_type"].(string)
		if resource != "Fetch" && resource != "XHR" {
			continue
		}
		raw, _ := e.Data["url"].(string)
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		method, _ := e.Data["method"].(string)
		endpoint := u.Scheme + "://" + u.Host + u.Path
		if u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || len(endpoint) > 2048 || len(method) > 16 {
			omitted["invalid or oversized endpoint"]++
			continue
		}
		key := method + " " + endpoint
		c := groups[key]
		if c == nil {
			if len(groups) >= 64 {
				omitted["operation budget"]++
				continue
			}
			c = &Candidate{Method: method, Endpoint: endpoint, Status: "inferred", Parameters: map[string][]string{}, Prerequisites: []string{"authentication and account identity", "dynamic state and required headers", "business outcome equivalence on fresh input/session"}, Interface: "http", Reason: "Observed application Fetch/XHR; background traffic can still match. Agent must select and validate."}
			groups[key] = c
		}
		if len(c.Evidence) < 16 {
			c.Evidence = append(c.Evidence, e.RunID+"/"+e.ID)
		} else {
			omitted["operation evidence budget"]++
		}
		for _, l := range e.Links {
			if l.ActionID != "" && !has(c.ActionIDs, l.ActionID) && len(c.ActionIDs) < 16 {
				c.ActionIDs = append(c.ActionIDs, l.ActionID)
			}
		}
		query := u.Query()
		params := []string{}
		for k := range query {
			params = append(params, k)
		}
		sort.Strings(params)
		for _, k := range params {
			if len(k) > 128 {
				omitted["query name budget"]++
				continue
			}
			vals := query[k]
			if _, ok := c.Parameters[k]; !ok && len(c.Parameters) >= 64 {
				omitted["query parameter budget"]++
				continue
			}
			for _, v := range vals {
				if len(v) > 256 || len(c.Parameters[k]) >= 8 {
					omitted["query value budget"]++
					continue
				}
				if !strings.Contains(v, "REDACTED") && !has(c.Parameters[k], v) {
					c.Parameters[k] = append(c.Parameters[k], v)
				}
			}
		}
	}
	keys := []string{}
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := []Candidate{}
	for _, k := range keys {
		c := groups[k]
		for p, vals := range c.Parameters {
			sort.Strings(vals)
			if len(vals) > 1 {
				c.VariableParameters = append(c.VariableParameters, p)
			}
		}
		sort.Strings(c.VariableParameters)
		out = append(out, *c)
	}
	return out
}
func has(xs []string, v string) bool {
	for _, s := range xs {
		if s == v {
			return true
		}
	}
	return false
}
