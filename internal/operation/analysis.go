package operation

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

// Fields describe observations, not a request schema or a validation guarantee.
type Field struct {
	Location       string   `json:"location"`
	Path           string   `json:"path"`
	Types          []string `json:"types"`
	Observations   int      `json:"observations"`
	DistinctValues int      `json:"distinct_values"`
	Variable       bool     `json:"variable"`
}
type Match struct {
	SourceRequest  string `json:"source_request_evidence"`
	SourceResponse string `json:"source_response_evidence"`
	SourceBody     string `json:"source_body_evidence"`
	TargetRequest  string `json:"target_request_evidence"`
	Ordering       string `json:"ordering_basis"`
}
type Dependency struct {
	SourceOperation string  `json:"source_operation"`
	TargetOperation string  `json:"target_operation"`
	SourcePath      string  `json:"source_body_path"`
	TargetLocation  string  `json:"target_location"`
	TargetPath      string  `json:"target_path"`
	Status          string  `json:"status"`
	Basis           string  `json:"basis"`
	DistinctValues  int     `json:"distinct_values"`
	Matches         []Match `json:"matches"`
}
type Analysis struct {
	Candidates   []Candidate    `json:"candidates"`
	Dependencies []Dependency   `json:"dependency_candidates"`
	Truncated    bool           `json:"truncated"`
	Omitted      map[string]int `json:"omitted"`
	Limitations  []string       `json:"limitations"`
}
type leaf struct{ location, path, kind, value string }
type request struct {
	event  evidence.Event
	op     string
	leaves []leaf
}
type source struct {
	request        request
	response, body evidence.Event
	leaf           leaf
}

func ref(e evidence.Event) string { return e.RunID + "/" + e.ID }
func scope(e evidence.Event) string {
	return fmt.Sprintf("%s\x00%s\x00%s\x00%d\x00%s\x00%s", e.AccountID, e.EnvironmentID, e.RunID, e.ProcessID, e.TargetID, e.SessionID)
}
func requestKey(e evidence.Event) string { return scope(e) + "\x00" + e.RequestID }
func pointer(key string) string {
	return strings.ReplaceAll(strings.ReplaceAll(key, "~", "~0"), "/", "~1")
}
func scalar(v any) (string, string) {
	switch x := v.(type) {
	case string:
		if strings.Contains(x, "REDACTED") || len(x) > 4096 {
			return "", ""
		}
		return "string", x
	case nil:
		return "null", "null"
	case bool:
		return "boolean", strconv.FormatBool(x)
	case float64:
		return "number", strconv.FormatFloat(x, 'g', -1, 64)
	case json.Number:
		return "number", string(x)
	}
	return "", ""
}

// Walk only JSON values that survived evidence redaction; no raw artifacts or
// headers enter inference. Every recursion, array, member and leaf is bounded.
func leaves(value any, location string, omitted map[string]int) []leaf {
	result := []leaf{}
	nodes := 0
	var walk func(any, string, int)
	walk = func(v any, path string, depth int) {
		nodes++
		if depth > 6 || nodes > 512 || len(result) >= 128 {
			omitted["field traversal budget"]++
			return
		}
		switch x := v.(type) {
		case map[string]any:
			keys := []string{}
			for k := range x {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for i, k := range keys {
				if i >= 64 {
					omitted["object member budget"] += len(keys) - i
					break
				}
				if len(k) > 256 || len(path)+len(k) > 2048 {
					omitted["field path budget"]++
					continue
				}
				walk(x[k], path+"/"+pointer(k), depth+1)
			}
		case []any:
			for i, item := range x {
				if i >= 8 {
					omitted["array item budget"] += len(x) - i
					break
				}
				walk(item, path+"/"+strconv.Itoa(i), depth+1)
			}
		default:
			kind, value := scalar(v)
			if kind == "" {
				omitted["redacted or unsupported field"]++
				return
			}
			result = append(result, leaf{location, path, kind, value})
		}
	}
	walk(value, "", 0)
	return result
}
func before(a, b evidence.Event) (string, bool) {
	if a.Clock.Source == "cdp-monotonic" && b.Clock.Source == a.Clock.Source && a.Clock.Unit == "seconds" && b.Clock.Unit == "seconds" && a.Clock.Value > 0 && b.Clock.Value > 0 {
		return "same-run/process/target/session CDP response timestamp precedes target request", a.Clock.Value < b.Clock.Value
	}
	return "", false // host ingestion order is not a substitute for source time
}
func Analyze(events []evidence.Event) Analysis {
	result := Analysis{Candidates: []Candidate{}, Dependencies: []Dependency{}, Omitted: map[string]int{}, Limitations: []string{
		"All candidates are inferred, never causal proof, execution authority or generated code.",
		"Exact endpoint paths only; no dynamic path templating or application/native IPC inference.",
		"Dependency matching uses non-redacted strings of 8..256 bytes, exact JSON/query values, same account/run/environment/process/target/session, and source-clock ordering. Short IDs, numbers, headers, secrets, transformed values and cross-run links are excluded.",
		"A response timestamp before a request does not prove when its body became available. Body extraction can arrive later in the journal.",
		"Fresh-input/session experiments and failure tests must verify suspected prerequisites before promotion.",
	}}
	if len(events) > 6000 {
		result.Omitted["event budget"] = len(events) - 6000
		events = events[:6000]
	}
	// Redact defensively for direct callers as well as already-redacted store rows.
	clean := make([]evidence.Event, len(events))
	for i, e := range events {
		clean[i] = e
		clean[i].Data, _ = evidence.Redact(e.Data).(map[string]any)
	}
	events = clean
	requests := map[string]request{}
	ambiguous := map[string]bool{}
	ordered := []request{}
	responses := map[string]evidence.Event{}
	bodies := map[string]evidence.Event{}
	for _, e := range events {
		key := requestKey(e)
		switch e.Kind {
		case "Network.requestWillBeSent":
			resource, _ := e.Data["resource_type"].(string)
			if resource != "Fetch" && resource != "XHR" {
				continue
			}
			raw, _ := e.Data["url"].(string)
			u, err := url.Parse(raw)
			if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
				continue
			}
			method, _ := e.Data["method"].(string)
			if method == "" {
				continue
			}
			r := request{event: e, op: method + " " + u.Scheme + "://" + u.Host + u.Path}
			q := map[string]any{}
			for k, v := range u.Query() {
				items := []any{}
				for _, x := range v {
					items = append(items, x)
				}
				q[k] = items
			}
			r.leaves = leaves(q, "query", result.Omitted)
			if body, ok := e.Data["body"]; ok {
				r.leaves = append(r.leaves, leaves(body, "request_body", result.Omitted)...)
			}
			if _, exists := requests[key]; exists {
				ambiguous[key] = true
			}
			requests[key] = r
			ordered = append(ordered, r)
		case "Network.responseReceived":
			if _, exists := responses[key]; exists {
				ambiguous[key] = true
			}
			responses[key] = e
		case "Network.body":
			if _, exists := bodies[key]; exists {
				ambiguous[key] = true
			}
			bodies[key] = e
		}
	}
	// Candidate grouping retains the existing query-value API for compatibility.
	result.Candidates = discover(events, result.Omitted)
	if len(result.Candidates) > 64 {
		result.Omitted["operation budget"] = len(result.Candidates) - 64
		result.Candidates = result.Candidates[:64]
	}
	admitted := map[string]bool{}
	for _, c := range result.Candidates {
		admitted[c.Method+" "+c.Endpoint] = true
	}
	type fieldAccum struct {
		field  Field
		values map[string]bool
	}
	fields := map[string]map[string]*fieldAccum{}
	for _, r := range ordered {
		if !admitted[r.op] {
			continue
		}
		if fields[r.op] == nil {
			fields[r.op] = map[string]*fieldAccum{}
		}
		for _, l := range r.leaves {
			key := l.location + ":" + l.path
			f := fields[r.op][key]
			if f == nil {
				if len(fields[r.op]) >= 64 {
					result.Omitted["operation field budget"]++
					continue
				}
				f = &fieldAccum{field: Field{Location: l.location, Path: l.path}, values: map[string]bool{}}
				fields[r.op][key] = f
			}
			f.field.Observations++
			if !has(f.field.Types, l.kind) {
				f.field.Types = append(f.field.Types, l.kind)
			}
			f.values[l.kind+":"+l.value] = true
		}
	}
	for i := range result.Candidates {
		c := &result.Candidates[i]
		keys := []string{}
		for key := range fields[c.Method+" "+c.Endpoint] {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			f := fields[c.Method+" "+c.Endpoint][key]
			f.field.DistinctValues = len(f.values)
			f.field.Variable = len(f.values) > 1
			sort.Strings(f.field.Types)
			c.Fields = append(c.Fields, f.field)
		}
	}
	index := map[string][]source{}
	sourcesIndexed := 0
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].event.Sequence < ordered[j].event.Sequence })
	for _, r := range ordered {
		key := requestKey(r.event)
		if ambiguous[key] || r.event.RequestID == "" || r.event.ProcessID <= 0 || !admitted[r.op] {
			continue
		}
		response, ok := responses[key]
		status, _ := response.Data["status"].(float64)
		body, hasBody := bodies[key]
		if !ok || !hasBody || status < 200 || status >= 300 {
			result.Omitted["missing or unsuccessful response"]++
			continue
		}
		value, hasJSON := body.Data["body"]
		if !hasJSON {
			result.Omitted["response JSON unavailable"]++
			continue
		}
		for _, l := range leaves(value, "response_body", result.Omitted) {
			if l.kind != "string" || len(l.value) < 8 || len(l.value) > 256 {
				continue
			}
			idx := scope(r.event) + "\x00" + l.value
			if sourcesIndexed >= 8192 {
				result.Omitted["source field index budget"]++
				continue
			}
			if len(index[idx]) >= 16 {
				result.Omitted["ambiguous source value budget"]++
				continue
			}
			index[idx] = append(index[idx], source{r, response, body, l})
			sourcesIndexed++
		}
	}
	type depAccum struct {
		dep    Dependency
		values map[string]bool
	}
	deps := map[string]*depAccum{}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].event.Sequence < ordered[j].event.Sequence })
	for _, r := range ordered {
		if !admitted[r.op] || ambiguous[requestKey(r.event)] || r.event.RequestID == "" || r.event.ProcessID <= 0 {
			continue
		}
		for _, l := range r.leaves {
			if l.kind != "string" || len(l.value) < 8 || len(l.value) > 256 {
				continue
			}
			sources := index[scope(r.event)+"\x00"+l.value]
			sort.Slice(sources, func(i, j int) bool { return sources[i].response.Sequence < sources[j].response.Sequence })
			for _, s := range sources {
				if requestKey(s.request.event) == requestKey(r.event) {
					continue
				}
				order, precedes := before(s.response, r.event)
				if !precedes {
					continue
				}
				key := s.request.op + "\x00" + r.op + "\x00" + s.leaf.path + "\x00" + l.location + "\x00" + l.path
				d := deps[key]
				if d == nil {
					if len(deps) >= 64 {
						result.Omitted["dependency budget"]++
						continue
					}
					d = &depAccum{dep: Dependency{SourceOperation: s.request.op, TargetOperation: r.op, SourcePath: s.leaf.path, TargetLocation: l.location, TargetPath: l.path, Status: "inferred", Basis: "exact non-redacted string match with compatible response/request order; common values can create false positives"}, values: map[string]bool{}}
					deps[key] = d
				}
				d.values[l.value] = true
				if len(d.dep.Matches) < 8 {
					d.dep.Matches = append(d.dep.Matches, Match{ref(s.request.event), ref(s.response), ref(s.body), ref(r.event), order})
				} else {
					result.Omitted["dependency match budget"]++
				}
			}
		}
	}
	for key := range ambiguous {
		if ambiguous[key] {
			result.Omitted["ambiguous reused request id"]++
		}
	}
	keys := []string{}
	for key := range deps {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		d := deps[key]
		d.dep.DistinctValues = len(d.values)
		result.Dependencies = append(result.Dependencies, d.dep)
	}
	for _, count := range result.Omitted {
		if count > 0 {
			result.Truncated = true
		}
	}
	return result
}
