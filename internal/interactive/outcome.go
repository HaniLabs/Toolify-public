package interactive

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/nativebroker"
)

// TextOutcome is an owner-defined projection of separate, visible Cua text
// nodes. It does not interpret prose, pixels or application transaction semantics.
// Prefix/suffix matching is exact. List fields select distinct nodes in captured
// order and require a separately observed integer count; they do not infer rows.
type TextOutcome struct {
	Page   string               `json:"page"`
	Fields map[string]TextField `json:"fields"`
}
type TextField struct {
	CountField string `json:"count_field,omitempty"`
	MaxItems   int    `json:"max_items,omitempty"`
	Prefix     string `json:"prefix"`
	Suffix     string `json:"suffix,omitempty"`
	Type       string `json:"type"` // text, integer, text_list or integer_list
}

func validateTextOutcome(o TextOutcome) error {
	if !nativebroker.ValidID(o.Page) || len(o.Fields) < 1 || len(o.Fields) > 16 {
		return errors.New("text outcome requires a page and 1..16 fields")
	}
	prefixes := map[string]bool{}
	for key, f := range o.Fields {
		if !nativebroker.ValidID(key) || len(key) > 64 || len(f.Prefix) < 1 || len(f.Prefix) > 200 || len(f.Suffix) > 200 || (f.Type != "text" && f.Type != "integer" && f.Type != "text_list" && f.Type != "integer_list") || prefixes[f.Prefix] {
			return errors.New("text outcome requires unique bounded prefixes and supported scalar/list fields")
		}
		if f.Type == "text_list" || f.Type == "integer_list" {
			count, ok := o.Fields[f.CountField]
			if !ok || f.CountField == key || count.Type != "integer" || f.MaxItems < 1 || f.MaxItems > 100 {
				return errors.New("list outcome requires a separate integer count_field and max_items 1..100")
			}
		} else if f.CountField != "" || f.MaxItems != 0 {
			return errors.New("list bounds are not allowed on scalar outcome fields")
		}
		prefixes[f.Prefix] = true
	}
	return nil
}
func exactInteger(text string) (int64, error) {
	n, err := strconv.ParseInt(text, 10, 64)
	if err != nil || strconv.FormatInt(n, 10) != text || n < -9007199254740991 || n > 9007199254740991 {
		return 0, errors.New("outcome integer must be canonical and within exact JSON range")
	}
	return n, nil
}

// ProjectText accepts only caller-filtered main-frame, in-viewport text nodes.
// The coordinator must independently check snapshot provenance and the fixed page.
func ProjectText(o TextOutcome, texts []string) (json.RawMessage, error) {
	if err := validateTextOutcome(o); err != nil {
		return nil, err
	}
	if len(texts) > 2048 {
		return nil, errors.New("too many outcome nodes")
	}
	result := map[string]any{}
	used := map[int]bool{}
	for key, f := range o.Fields {
		if f.Type == "text_list" || f.Type == "integer_list" {
			continue
		}
		selected := -1
		value := ""
		for i, text := range texts {
			if !strings.HasPrefix(text, f.Prefix) || !strings.HasSuffix(text, f.Suffix) || len(text) < len(f.Prefix)+len(f.Suffix) {
				continue
			}
			if len(text) > 4096 || selected != -1 {
				return nil, errors.New("ambiguous or oversized text outcome")
			}
			selected = i
			value = text[len(f.Prefix) : len(text)-len(f.Suffix)]
		}
		if selected < 0 || used[selected] {
			return nil, errors.New("missing or shared text outcome node")
		}
		used[selected] = true
		if f.Type == "integer" {
			n, err := exactInteger(value)
			if err != nil {
				return nil, err
			}
			result[key] = n
		} else {
			result[key] = value
		}
	}
	for key, f := range o.Fields {
		if f.Type != "text_list" && f.Type != "integer_list" {
			continue
		}
		count := result[f.CountField].(int64) // validated separate scalar integer
		if count < 0 || count > int64(f.MaxItems) {
			return nil, errors.New("list outcome count exceeds declared bounds")
		}
		values := []any{}
		for i, text := range texts {
			if !strings.HasPrefix(text, f.Prefix) || !strings.HasSuffix(text, f.Suffix) || len(text) < len(f.Prefix)+len(f.Suffix) {
				continue
			}
			if used[i] || len(text) > 4096 || len(values) >= f.MaxItems {
				return nil, errors.New("shared or oversized list outcome")
			}
			used[i] = true
			value := text[len(f.Prefix) : len(text)-len(f.Suffix)]
			if f.Type == "integer_list" {
				n, err := exactInteger(value)
				if err != nil {
					return nil, err
				}
				values = append(values, n)
			} else {
				values = append(values, value)
			}
		}
		if len(values) != int(count) {
			return nil, errors.New("visible list length does not match its separate count")
		}
		result[key] = values
	}
	encoded, err := json.Marshal(result)
	if len(encoded) > 64<<10 {
		return nil, errors.New("projected text outcome exceeds 64 KiB")
	}
	return encoded, err
}
