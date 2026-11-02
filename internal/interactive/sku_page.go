package interactive

import (
	"encoding/json"
	"errors"
	"net/url"
	"path"
	"strings"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/jsonvalue"
)

// SKUPageTemplate describes a single numeric SKU inserted into a fixed URL
// path. It is a standalone resolver: merely defining one grants no browser
// authority. A host must bind its output to the workflow input, admission,
// execution, observed target, and validation before granting navigation.
type SKUPageTemplate struct {
	Prefix     string `json:"prefix"`
	Suffix     string `json:"suffix"`
	InputField string `json:"input_field"`
	MinDigits  int    `json:"min_digits"`
	MaxDigits  int    `json:"max_digits"`
}

// ResolveSKUPage rejects ambiguous input JSON and constructs only a URL under
// an exactly declared origin. The input contract is deliberately one-field:
// adding store, shipping, or other semantics requires a separate binding.
func ResolveSKUPage(t SKUPageTemplate, input json.RawMessage, origins []string) (string, error) {
	if t.InputField == "" || len(t.InputField) > 64 || t.MinDigits < 1 || t.MaxDigits > 20 || t.MinDigits > t.MaxDigits || len(t.Prefix)+len(t.Suffix) > 2000 {
		return "", errors.New("invalid SKU page template")
	}
	for _, c := range t.InputField {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_') {
			return "", errors.New("invalid SKU input field")
		}
	}
	if strings.ContainsAny(t.Prefix+t.Suffix, "%?#\\") {
		return "", errors.New("encoded paths, queries and fragments are not permitted")
	}
	for _, c := range t.Suffix {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == '~' || c == '/') {
			return "", errors.New("invalid SKU path suffix")
		}
	}
	base, err := url.Parse(t.Prefix)
	if err != nil || (base.Scheme != "https" && base.Scheme != "http") || base.Host == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" || base.RawPath != "" || base.Path == "" || !strings.HasPrefix(base.Path, "/") {
		return "", errors.New("SKU must be inserted into an explicit HTTP(S) path")
	}
	if base.Scheme == "http" && base.Hostname() != "127.0.0.1" && base.Hostname() != "::1" {
		return "", errors.New("plain HTTP is permitted only for literal loopback fixtures")
	}
	origin := base.Scheme + "://" + base.Host
	allowed := false
	for _, v := range origins {
		allowed = allowed || v == origin
	}
	if !allowed {
		return "", errors.New("SKU page origin is not granted")
	}
	value, err := jsonvalue.Decode(input)
	object, ok := value.(map[string]any)
	if err != nil || !ok || len(object) != 1 {
		return "", errors.New("exactly one SKU input field is required")
	}
	sku, ok := object[t.InputField].(string)
	if !ok || len(sku) < t.MinDigits || len(sku) > t.MaxDigits || len(sku) > 1 && sku[0] == '0' {
		return "", errors.New("SKU must be a canonical bounded decimal string")
	}
	for _, c := range sku {
		if c < '0' || c > '9' {
			return "", errors.New("SKU must contain only ASCII digits")
		}
	}
	resolved := t.Prefix + sku + t.Suffix
	u, err := url.Parse(resolved)
	if err != nil || u.Scheme+"://"+u.Host != origin || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.RawPath != "" || !strings.HasPrefix(u.Path, "/") || strings.Contains(u.Path, "//") {
		return "", errors.New("resolved SKU page escaped its origin or path")
	}
	for _, c := range u.Path {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == '~' || c == '/') {
			return "", errors.New("invalid SKU page path")
		}
	}
	trimmed := strings.TrimSuffix(u.Path, "/")
	if trimmed == "" || path.Clean(trimmed) != trimmed {
		return "", errors.New("non-canonical SKU page path")
	}
	return u.String(), nil
}

// MatchesSKUPage only accepts the exact input-bound page. A redirect, even to
// the same origin or another path containing the SKU, is not covered by this
// contract and requires a separate explicitly validated redirect policy.
func MatchesSKUPage(t SKUPageTemplate, input json.RawMessage, origins []string, observed string) bool {
	want, err := ResolveSKUPage(t, input, origins)
	return err == nil && observed == want
}
