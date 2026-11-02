package interactive

import (
	"encoding/json"
	"errors"
	"net/url"
	"path"
	"strings"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/jsonvalue"
)

// CompositeQueryTemplate describes a single JSON query parameter. This is a
// standalone constructor, not executable authority. The trusted coordinator
// must bind its result to both broker admission and protected observations.
// Blank string leaves in Object are mandatory slots; other values are fixed.
type CompositeQueryTemplate struct {
	Endpoint string                    `json:"endpoint"`
	QueryKey string                    `json:"query_key"`
	Object   json.RawMessage           `json:"object"`
	Fields   map[string]CompositeField `json:"fields"`
	Slots    []CompositeSlot           `json:"slots"`
}

// CompositeField permits only bounded ASCII decimal strings. Leading zeroes
// may be necessary for postal codes and are an explicit per-field policy.
type CompositeField struct {
	MinDigits        int  `json:"min_digits"`
	MaxDigits        int  `json:"max_digits"`
	AllowLeadingZero bool `json:"allow_leading_zero,omitempty"`
}

type CompositeSlot struct {
	Path  []string `json:"path"`
	Field string   `json:"field"`
}

type BoundCompositeQuery struct {
	URL   string
	Value string
}

func compositeName(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}

// BindCompositeQuery rejects duplicate object members, unbound placeholders,
// unexpected inputs and any attempt to alter the endpoint or query shape.
// Paths address object members only. All slots for a field receive the same
// admitted input string, including repeated ZIP or store placements.
func BindCompositeQuery(t CompositeQueryTemplate, input json.RawMessage, origins []string) (BoundCompositeQuery, error) {
	var zero BoundCompositeQuery
	if len(t.Endpoint) > 2048 || len(t.Object) > 8192 || !compositeName(t.QueryKey) || len(t.Fields) == 0 || len(t.Fields) > 8 || len(t.Slots) == 0 || len(t.Slots) > 32 || strings.ContainsAny(t.Endpoint, "%?#\\") {
		return zero, errors.New("invalid composite query template bounds")
	}
	u, err := url.Parse(t.Endpoint)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.Path == "" || u.RawPath != "" || u.RawQuery != "" || u.Fragment != "" || strings.Contains(u.Path, "//") || path.Clean(u.Path) != u.Path {
		return zero, errors.New("fixed canonical endpoint required")
	}
	if u.Scheme == "http" && u.Hostname() != "127.0.0.1" && u.Hostname() != "::1" {
		return zero, errors.New("plain HTTP is permitted only for literal loopback fixtures")
	}
	origin := u.Scheme + "://" + u.Host
	allowed := false
	for _, x := range origins {
		allowed = allowed || x == origin
	}
	if !allowed {
		return zero, errors.New("composite query origin is not granted")
	}
	for _, c := range u.Path {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == '~' || c == '/') {
			return zero, errors.New("invalid composite endpoint path")
		}
	}
	decoded, err := jsonvalue.Decode(input)
	inputs, ok := decoded.(map[string]any)
	if err != nil || !ok || len(inputs) != len(t.Fields) {
		return zero, errors.New("exact composite input object required")
	}
	values := map[string]string{}
	for key, field := range t.Fields {
		if !compositeName(key) || field.MinDigits < 1 || field.MaxDigits > 20 || field.MinDigits > field.MaxDigits {
			return zero, errors.New("invalid composite input field")
		}
		v, ok := inputs[key].(string)
		if !ok || len(v) < field.MinDigits || len(v) > field.MaxDigits || !field.AllowLeadingZero && len(v) > 1 && v[0] == '0' {
			return zero, errors.New("input must be a bounded decimal string")
		}
		for _, c := range v {
			if c < '0' || c > '9' {
				return zero, errors.New("input must contain ASCII digits")
			}
		}
		values[key] = v
	}
	decoded, err = jsonvalue.Decode(t.Object)
	root, ok := decoded.(map[string]any)
	if err != nil || !ok || root == nil {
		return zero, errors.New("unambiguous JSON template object required")
	}
	used := map[string]bool{}
	paths := map[string]bool{}
	for _, slot := range t.Slots {
		value, found := values[slot.Field]
		if !found || len(slot.Path) < 1 || len(slot.Path) > 12 {
			return zero, errors.New("invalid composite slot")
		}
		encodedPath, _ := json.Marshal(slot.Path)
		if paths[string(encodedPath)] {
			return zero, errors.New("duplicate composite slot")
		}
		paths[string(encodedPath)] = true
		node := root
		for i, part := range slot.Path {
			if part == "" || len(part) > 100 {
				return zero, errors.New("invalid composite slot path")
			}
			v, exists := node[part]
			if !exists {
				return zero, errors.New("missing composite slot")
			}
			if i == len(slot.Path)-1 {
				placeholder, ok := v.(string)
				if !ok || placeholder != "" {
					return zero, errors.New("composite slot must target a blank string leaf")
				}
				node[part] = value
				continue
			}
			node, ok = v.(map[string]any)
			if !ok || node == nil {
				return zero, errors.New("composite slot traverses a non-object")
			}
		}
		used[slot.Field] = true
	}
	if len(used) != len(t.Fields) || hasCompositeBlank(root) {
		return zero, errors.New("all fields and placeholders must be bound")
	}
	body, err := json.Marshal(root)
	if err != nil || len(body) > 4096 {
		return zero, errors.New("bound composite query exceeds budget")
	}
	query := url.Values{t.QueryKey: []string{string(body)}}
	u.RawQuery = query.Encode()
	return BoundCompositeQuery{URL: u.String(), Value: string(body)}, nil
}

// Reject all undeclared empty-string placeholders, including inside arrays.
func hasCompositeBlank(value any) bool {
	switch v := value.(type) {
	case string:
		return v == ""
	case map[string]any:
		for _, child := range v {
			if hasCompositeBlank(child) {
				return true
			}
		}
	case []any:
		for _, child := range v {
			if hasCompositeBlank(child) {
				return true
			}
		}
	}
	return false
}

// MatchesCompositeQuery requires exactly the generated endpoint and exactly
// one query parameter, with the same serialized JSON value. It does not prove
// anything about the response, target, visibility, or fulfillment status.
func MatchesCompositeQuery(t CompositeQueryTemplate, input json.RawMessage, origins []string, observed string) bool {
	bound, err := BindCompositeQuery(t, input, origins)
	if err != nil {
		return false
	}
	actual, err := url.Parse(observed)
	if err != nil || actual.User != nil || actual.Fragment != "" || actual.RawPath != "" {
		return false
	}
	want, err := url.Parse(bound.URL)
	if err != nil || actual.Scheme != want.Scheme || actual.Host != want.Host || actual.Path != want.Path {
		return false
	}
	query, err := url.ParseQuery(actual.RawQuery)
	return err == nil && len(query) == 1 && len(query[t.QueryKey]) == 1 && query[t.QueryKey][0] == bound.Value
}
