package operation

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/url"
	"sort"
	"strings"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

// CompareSamples describes repeated observations. It never joins a response in
// one capture to a request in another, nor infers that a changed field is input.
type Sample struct {
	RunID  string
	Events []evidence.Event
}
type FieldRun struct {
	RunID          string   `json:"run_id"`
	Observations   int      `json:"observations"`
	DistinctValues int      `json:"distinct_values"`
	Evidence       []string `json:"request_evidence"`
}
type FieldComparison struct {
	Location  string     `json:"location"`
	Path      string     `json:"path"`
	Types     []string   `json:"types"`
	Pattern   string     `json:"observed_pattern"`
	Runs      []FieldRun `json:"runs"`
	Missing   []string   `json:"not_observed_in_runs"`
	EqualSets [][]string `json:"equal_observed_value_sets"`
}
type OperationComparison struct {
	Method   string            `json:"method"`
	Endpoint string            `json:"endpoint"`
	Runs     []string          `json:"observed_in_runs"`
	Missing  []string          `json:"not_observed_in_runs"`
	Fields   []FieldComparison `json:"fields"`
}
type DependencyRun struct {
	RunID      string     `json:"run_id"`
	Dependency Dependency `json:"observation"`
}
type RepeatedDependency struct {
	Status  string          `json:"status"`
	Runs    []DependencyRun `json:"runs"`
	Missing []string        `json:"not_observed_in_runs"`
}
type Comparison struct {
	Operations   []OperationComparison `json:"operations"`
	Dependencies []RepeatedDependency  `json:"dependency_comparisons"`
	Omitted      map[string]int        `json:"omitted"`
	Analyses     map[string]Analysis   `json:"-"`
	Limitations  []string              `json:"limitations"`
}
type fieldSample struct {
	values map[[32]byte]bool
	refs   []string
	count  int
}
type fieldGroup struct {
	location, path string
	types          map[string]bool
	runs           map[string]*fieldSample
}
type operationGroup struct {
	method, endpoint string
	runs             map[string]bool
	fields           map[string]*fieldGroup
}

func CompareSamples(samples []Sample) (Comparison, error) {
	out := Comparison{Operations: []OperationComparison{}, Dependencies: []RepeatedDependency{}, Omitted: map[string]int{}, Analyses: map[string]Analysis{}, Limitations: []string{
		"Observed value-set equality and variation do not establish input mappings, required fields or causal effects. Compare controlled inputs and independently validate outcomes.",
		"Not observed is not absent: redaction, capture loss and sampling budgets can omit fields, operations and dependencies.",
		"Dependency matches remain inferred within each capture using its original source clocks and scope. No cross-capture dataflow or causal link is constructed.",
		"Only redacted Fetch/XHR query and JSON-body scalar leaves are compared. Headers, protected artifacts, transformed values and native calls are excluded.",
	}}
	if len(samples) < 2 || len(samples) > 4 {
		return out, errors.New("comparison needs two to four captures")
	}
	seen := map[string]bool{}
	account, environment := "", ""
	groups := map[string]*operationGroup{}
	deps := map[string][]DependencyRun{}
	fieldCount := 0
	for _, sample := range samples {
		if !evidence.ValidID(sample.RunID) || seen[sample.RunID] || len(sample.Events) > 1500 {
			return out, errors.New("invalid or oversized comparison sample")
		}
		seen[sample.RunID] = true
		for _, e := range sample.Events {
			if account == "" {
				account = e.AccountID
				environment = e.EnvironmentID
			}
			if !evidence.ValidID(e.AccountID) || !evidence.ValidID(e.EnvironmentID) || !evidence.ValidID(e.ID) || e.RunID != sample.RunID || e.AccountID != account || e.EnvironmentID != environment {
				return out, errors.New("comparison scope mismatch")
			}
		}
		analysis := Analyze(sample.Events)
		out.Analyses[sample.RunID] = analysis
		admitted := map[string]bool{}
		for _, c := range analysis.Candidates {
			key := c.Method + " " + c.Endpoint
			admitted[key] = true
			g := groups[key]
			if g == nil {
				if len(groups) >= 32 {
					out.Omitted["comparison operation budget"]++
					continue
				}
				g = &operationGroup{c.Method, c.Endpoint, map[string]bool{}, map[string]*fieldGroup{}}
				groups[key] = g
			}
			g.runs[sample.RunID] = true
		}
		for _, e := range sample.Events {
			if e.Kind != "Network.requestWillBeSent" {
				continue
			}
			data, _ := evidence.Redact(e.Data).(map[string]any)
			resource, _ := data["resource_type"].(string)
			if resource != "Fetch" && resource != "XHR" {
				continue
			}
			raw, _ := data["url"].(string)
			u, err := url.Parse(raw)
			if err != nil {
				continue
			}
			method, _ := data["method"].(string)
			key := method + " " + u.Scheme + "://" + u.Host + u.Path
			g := groups[key]
			if !admitted[key] || g == nil {
				continue
			}
			q := map[string]any{}
			for k, vals := range u.Query() {
				values := []any{}
				for _, v := range vals {
					values = append(values, v)
				}
				q[k] = values
			}
			fields := leaves(q, "query", out.Omitted)
			if body, ok := data["body"]; ok {
				fields = append(fields, leaves(body, "request_body", out.Omitted)...)
			}
			for _, l := range fields {
				key := l.location + ":" + l.path
				fg := g.fields[key]
				if fg == nil {
					if fieldCount >= 256 || len(g.fields) >= 64 {
						out.Omitted["comparison field budget"]++
						continue
					}
					fg = &fieldGroup{l.location, l.path, map[string]bool{}, map[string]*fieldSample{}}
					g.fields[key] = fg
					fieldCount++
				}
				fg.types[l.kind] = true
				f := fg.runs[sample.RunID]
				if f == nil {
					f = &fieldSample{values: map[[32]byte]bool{}, refs: []string{}}
					fg.runs[sample.RunID] = f
				}
				f.count++
				f.values[sha256.Sum256([]byte(l.kind+":"+l.value))] = true
				if !has(f.refs, ref(e)) {
					if len(f.refs) < 4 {
						f.refs = append(f.refs, ref(e))
					} else {
						out.Omitted["comparison field reference budget"]++
					}
				}
			}
		}
		for _, d := range analysis.Dependencies {
			key := strings.Join([]string{d.SourceOperation, d.TargetOperation, d.SourcePath, d.TargetLocation, d.TargetPath}, "\x00")
			if _, ok := deps[key]; !ok && len(deps) >= 64 {
				out.Omitted["comparison dependency budget"]++
				continue
			}
			deps[key] = append(deps[key], DependencyRun{sample.RunID, d})
		}
	}
	keys := sortedKeys(groups)
	for _, key := range keys {
		g := groups[key]
		c := OperationComparison{Method: g.method, Endpoint: g.endpoint, Runs: []string{}, Missing: []string{}, Fields: []FieldComparison{}}
		for _, s := range samples {
			if g.runs[s.RunID] {
				c.Runs = append(c.Runs, s.RunID)
			} else {
				c.Missing = append(c.Missing, s.RunID)
			}
		}
		for _, key := range sortedKeys(g.fields) {
			fg := g.fields[key]
			f := FieldComparison{Location: fg.location, Path: fg.path, Types: sortedKeys(fg.types), Runs: []FieldRun{}, Missing: []string{}, EqualSets: [][]string{}}
			representatives := []*fieldSample{}
			within := false
			for _, s := range samples {
				fs := fg.runs[s.RunID]
				if fs == nil {
					f.Missing = append(f.Missing, s.RunID)
					continue
				}
				f.Runs = append(f.Runs, FieldRun{s.RunID, fs.count, len(fs.values), fs.refs})
				within = within || len(fs.values) > 1
				group := -1
				for i, r := range representatives {
					if sameValues(r.values, fs.values) {
						group = i
						break
					}
				}
				if group < 0 {
					group = len(representatives)
					representatives = append(representatives, fs)
					f.EqualSets = append(f.EqualSets, []string{})
				}
				f.EqualSets[group] = append(f.EqualSets[group], s.RunID)
			}
			switch {
			case len(f.Runs) < 2:
				f.Pattern = "insufficient_observations"
			case within:
				f.Pattern = "varies_within_capture"
			case len(f.EqualSets) > 1:
				f.Pattern = "differs_between_captures"
			default:
				f.Pattern = "same_observed_value"
			}
			c.Fields = append(c.Fields, f)
		}
		out.Operations = append(out.Operations, c)
	}
	for _, key := range sortedKeys(deps) {
		d := RepeatedDependency{Status: "inferred", Runs: deps[key], Missing: []string{}}
		present := map[string]bool{}
		for _, r := range d.Runs {
			present[r.RunID] = true
		}
		for _, s := range samples {
			if !present[s.RunID] {
				d.Missing = append(d.Missing, s.RunID)
			}
		}
		out.Dependencies = append(out.Dependencies, d)
	}
	return out, nil
}
func sortedKeys[V any](m map[string]V) []string {
	keys := []string{}
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
func sameValues(a, b map[[32]byte]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if !b[k] {
			return false
		}
	}
	return true
}

// A defensive output cap also bounds JSON/MCP encoding overhead at the service.
func (c Comparison) CheckSize() error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	if len(b) > 2<<20 {
		return errors.New("comparison result exceeds two MiB")
	}
	return nil
}
