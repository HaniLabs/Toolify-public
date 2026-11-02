package operation

import (
	"encoding/json"
	"math"
	"net/url"
	"sort"
	"strings"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

// ProxyObservation contains an explicitly authorized protected original. It is
// never serialized into the returned analysis or ordinary evidence metadata.
type ProxyObservation struct {
	Event evidence.Event
	Raw   []byte
}
type proxyFlow struct {
	event                evidence.Event
	op, method, endpoint string
	started, finished    float64
	request, response    []leaf
}

func proxyScope(e evidence.Event) string {
	return e.AccountID + "\x00" + e.EnvironmentID + "\x00" + e.RunID + "\x00" + e.TargetID
}
func AnalyzeProxy(rows []ProxyObservation) Analysis {
	result := Analysis{Candidates: []Candidate{}, Dependencies: []Dependency{}, Omitted: map[string]int{}, Limitations: []string{
		"Explicit network-original permission is required. Known-key redaction is heuristic; endpoint paths and field names may still contain private data.",
		"Proxy exchanges have unknown app/device/process attribution. Candidates and exact-value dependencies remain inferred, not execution authority or generated code.",
		"Same account/environment/run/listener only; host-wall response completion must precede target request start. Clock jumps, buffering and shared clients preclude causal proof.",
		"Only exact non-redacted strings of 8..256 bytes are linked. Headers, compressed/non-JSON/omitted bodies, short IDs, transformed values and cross-run relationships are excluded.",
		"No query/body value examples are returned; counts and JSON Pointers describe observed fields, not required input schemas. Fresh outcome and failure tests remain necessary.",
	}}
	if len(rows) > 256 {
		result.Omitted["flow budget"] += len(rows) - 256
		rows = rows[:256]
	}
	flows := []proxyFlow{}
	seen := map[string]int{}
	bytes := 0
	for _, row := range rows {
		bytes += len(row.Raw)
		if bytes > 8<<20 {
			result.Omitted["original byte budget"]++
			break
		}
		e := row.Event
		var v struct {
			ID                  string `json:"flow_id"`
			URL, Origin, Method string
			Status              int
			Failed              bool
			Started, Finished   float64
			Request, Response   *struct {
				Body    []byte `json:"body_base64"`
				Omitted bool   `json:"body_omitted"`
			}
		}
		if len(row.Raw) > 400000 || json.Unmarshal(row.Raw, &v) != nil || e.Kind != "network.http.flow" || e.TargetType != "http-proxy" || e.TargetID == "" || e.AccountID == "" || e.EnvironmentID == "" || e.RunID == "" || len(v.ID) != 36 || v.ID != e.RequestID || e.Clock.Source != "mitmproxy-host-wall" || e.Clock.Unit != "unix-seconds" || v.Started <= 0 || v.Finished < v.Started || math.IsNaN(v.Started) || math.IsInf(v.Started, 0) || math.IsNaN(v.Finished) || math.IsInf(v.Finished, 0) {
			result.Omitted["invalid proxy flow scope or clock"]++
			continue
		}
		u, err := url.Parse(v.URL)
		if err != nil || u.Host == "" || u.Scheme != "http" || u.User != nil || u.Fragment != "" || u.Scheme+"://"+u.Host != v.Origin || len(v.Method) < 1 || len(v.Method) > 16 || strings.Trim(v.Method, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") != "" {
			result.Omitted["invalid endpoint"]++
			continue
		}
		if _, err := url.ParseQuery(u.RawQuery); err != nil {
			result.Omitted["invalid query encoding"]++
			continue
		}
		cleaned, _ := evidence.Redact(v.URL).(string)
		u, err = url.Parse(cleaned)
		if err != nil {
			result.Omitted["invalid redacted endpoint"]++
			continue
		}
		endpoint := u.Scheme + "://" + u.Host + u.EscapedPath()
		if len(endpoint) > 2048 {
			result.Omitted["endpoint budget"]++
			continue
		}
		f := proxyFlow{event: e, op: v.Method + " " + endpoint, method: v.Method, endpoint: endpoint, started: v.Started, finished: v.Finished}
		q := map[string]any{}
		for key, vals := range u.Query() {
			a := []any{}
			for _, val := range vals {
				a = append(a, val)
			}
			q[key] = a
		}
		f.request = leaves(evidence.Redact(q), "query", result.Omitted)
		body := func(raw []byte, location string) []leaf {
			if len(raw) == 0 {
				return nil
			}
			if len(raw) > 65536 {
				result.Omitted["body budget"]++
				return nil
			}
			var value any
			if json.Unmarshal(raw, &value) != nil {
				result.Omitted["non-JSON body"]++
				return nil
			}
			return leaves(evidence.Redact(value), location, result.Omitted)
		}
		if v.Request != nil && !v.Request.Omitted {
			f.request = append(f.request, body(v.Request.Body, "request_body")...)
		} else {
			result.Omitted["request body unavailable"]++
		}
		if !v.Failed && v.Status >= 200 && v.Status < 300 && v.Response != nil && !v.Response.Omitted {
			f.response = body(v.Response.Body, "response_body")
		} else {
			result.Omitted["successful response body unavailable"]++
		}
		key := proxyScope(e) + "\x00" + e.RequestID
		seen[key]++
		flows = append(flows, f)
	}
	sort.SliceStable(flows, func(i, j int) bool { return flows[i].event.Sequence < flows[j].event.Sequence })
	type accum struct {
		c      Candidate
		fields map[string]*Field
		values map[string]map[string]bool
	}
	groups := map[string]*accum{}
	admitted := []proxyFlow{}
	for _, f := range flows {
		if seen[proxyScope(f.event)+"\x00"+f.event.RequestID] != 1 {
			result.Omitted["ambiguous reused flow id"]++
			continue
		}
		g := groups[f.op]
		if g == nil {
			if len(groups) >= 64 {
				result.Omitted["operation budget"]++
				continue
			}
			g = &accum{c: Candidate{Method: f.method, Endpoint: f.endpoint, Status: "inferred", Interface: "http", Parameters: map[string][]string{}, Prerequisites: []string{"account and endpoint authority", "fresh dynamic state", "verified outcome equivalence"}, Reason: "Observed selected proxy exchange; source app/process unknown. Agent selects and validates."}, fields: map[string]*Field{}, values: map[string]map[string]bool{}}
			groups[f.op] = g
		}
		if len(g.c.Evidence) < 16 {
			g.c.Evidence = append(g.c.Evidence, ref(f.event))
		} else {
			result.Omitted["operation evidence budget"]++
		}
		for _, link := range f.event.Links {
			if link.ActionID != "" && !has(g.c.ActionIDs, link.ActionID) {
				if len(g.c.ActionIDs) < 16 {
					g.c.ActionIDs = append(g.c.ActionIDs, link.ActionID)
				} else {
					result.Omitted["action budget"]++
				}
			}
		}
		for _, l := range f.request {
			key := l.location + ":" + l.path
			field := g.fields[key]
			if field == nil {
				if len(g.fields) >= 64 {
					result.Omitted["operation field budget"]++
					continue
				}
				field = &Field{Location: l.location, Path: l.path}
				g.fields[key] = field
				g.values[key] = map[string]bool{}
			}
			field.Observations++
			if !has(field.Types, l.kind) {
				field.Types = append(field.Types, l.kind)
			}
			g.values[key][l.kind+":"+l.value] = true
		}
		admitted = append(admitted, f)
	}
	keys := []string{}
	for key := range groups {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		g := groups[key]
		fields := []string{}
		for f := range g.fields {
			fields = append(fields, f)
		}
		sort.Strings(fields)
		for _, f := range fields {
			v := g.fields[f]
			v.DistinctValues = len(g.values[f])
			v.Variable = v.DistinctValues > 1
			sort.Strings(v.Types)
			g.c.Fields = append(g.c.Fields, *v)
		}
		result.Candidates = append(result.Candidates, g.c)
	}
	type sourceValue struct {
		flow proxyFlow
		leaf leaf
	}
	index := map[string][]sourceValue{}
	indexed := 0
	for _, f := range admitted {
		for _, l := range f.response {
			if l.kind != "string" || len(l.value) < 8 || len(l.value) > 256 {
				continue
			}
			key := proxyScope(f.event) + "\x00" + l.value
			if indexed >= 8192 || len(index[key]) >= 16 {
				result.Omitted["source index budget"]++
				continue
			}
			index[key] = append(index[key], sourceValue{f, l})
			indexed++
		}
	}
	type depAccum struct {
		d      Dependency
		values map[string]bool
	}
	deps := map[string]*depAccum{}
	for _, f := range admitted {
		for _, l := range f.request {
			if l.kind != "string" || len(l.value) < 8 || len(l.value) > 256 {
				continue
			}
			for _, source := range index[proxyScope(f.event)+"\x00"+l.value] {
				if source.flow.event.RequestID == f.event.RequestID || source.flow.finished >= f.started {
					continue
				}
				key := source.flow.op + "\x00" + f.op + "\x00" + source.leaf.path + "\x00" + l.location + "\x00" + l.path
				d := deps[key]
				if d == nil {
					if len(deps) >= 64 {
						result.Omitted["dependency budget"]++
						continue
					}
					d = &depAccum{d: Dependency{SourceOperation: source.flow.op, TargetOperation: f.op, SourcePath: source.leaf.path, TargetLocation: l.location, TargetPath: l.path, Status: "inferred", Basis: "exact redacted value match in ordered proxy exchanges; shared listener and clock uncertainty exclude causal attribution"}, values: map[string]bool{}}
					deps[key] = d
				}
				d.values[l.value] = true
				if len(d.d.Matches) < 8 {
					r := ref(source.flow.event)
					d.d.Matches = append(d.d.Matches, Match{r, r, r, ref(f.event), "same account/environment/run/listener host-wall completion precedes request start; no process identity"})
				} else {
					result.Omitted["dependency match budget"]++
				}
			}
		}
	}
	keys = nil
	for key := range deps {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		d := deps[key]
		d.d.DistinctValues = len(d.values)
		result.Dependencies = append(result.Dependencies, d.d)
	}
	for _, count := range result.Omitted {
		if count > 0 {
			result.Truncated = true
		}
	}
	return result
}
