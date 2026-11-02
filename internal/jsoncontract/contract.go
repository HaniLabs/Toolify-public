// Package jsoncontract implements an explicit bounded schema subset, not a full
// JSON Schema engine. Unsupported keywords are errors rather than annotations.
package jsoncontract

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/jsonvalue"
)

type Node struct {
	Type             string
	Properties       map[string]*Node
	Required         map[string]bool
	Items            *Node
	Min, Max         *big.Rat
	MinSize, MaxSize int
	Enum             []any
}

func Parse(raw json.RawMessage) (*Node, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if len(raw) > 32<<10 {
		return nil, errors.New("schema exceeds 32 KiB")
	}
	value, err := jsonvalue.Decode(raw)
	if err != nil {
		return nil, fmt.Errorf("schema: %w", err)
	}
	count := 0
	return schema(value, 0, &count)
}
func schema(value any, depth int, count *int) (*Node, error) {
	*count++
	if depth > 8 || *count > 256 {
		return nil, errors.New("schema depth/node budget exceeded")
	}
	m, ok := value.(map[string]any)
	if !ok {
		return nil, errors.New("schema must be an object")
	}
	typ, ok := m["type"].(string)
	if !ok {
		return nil, errors.New("schema requires one explicit type")
	}
	n := &Node{Type: typ, MinSize: 0, MaxSize: 4096}
	allowed := map[string]bool{"type": true, "enum": true}
	switch typ {
	case "object":
		allowed["properties"] = true
		allowed["required"] = true
		allowed["additionalProperties"] = true
		if m["additionalProperties"] != false {
			return nil, errors.New("object schema requires additionalProperties:false")
		}
		props, ok := m["properties"].(map[string]any)
		if !ok || len(props) > 64 {
			return nil, errors.New("object schema needs at most 64 declared properties")
		}
		n.Properties = map[string]*Node{}
		n.Required = map[string]bool{}
		for _, key := range keys(props) {
			if len(key) > 256 {
				return nil, errors.New("property name exceeds budget")
			}
			child, err := schema(props[key], depth+1, count)
			if err != nil {
				return nil, err
			}
			n.Properties[key] = child
		}
		if required, exists := m["required"]; exists {
			list, ok := required.([]any)
			if !ok || len(list) > 64 {
				return nil, errors.New("required must be a bounded string array")
			}
			for _, entry := range list {
				key, ok := entry.(string)
				if !ok || n.Properties[key] == nil || n.Required[key] {
					return nil, errors.New("required property is unknown or duplicated")
				}
				n.Required[key] = true
			}
		}
	case "array":
		allowed["items"] = true
		allowed["minItems"] = true
		allowed["maxItems"] = true
		child, err := schema(m["items"], depth+1, count)
		if err != nil {
			return nil, err
		}
		n.Items = child
		if err = n.size(m, "minItems", "maxItems", 4096); err != nil {
			return nil, err
		}
	case "string":
		allowed["minLength"] = true
		allowed["maxLength"] = true
		if err := n.size(m, "minLength", "maxLength", 65536); err != nil {
			return nil, err
		}
	case "number", "integer":
		allowed["minimum"] = true
		allowed["maximum"] = true
		for _, key := range []string{"minimum", "maximum"} {
			if v, exists := m[key]; exists {
				num, ok := v.(json.Number)
				if !ok {
					return nil, errors.New("numeric bound must be a number")
				}
				f, err := number(num)
				if err != nil {
					return nil, err
				}
				if key == "minimum" {
					n.Min = f
				} else {
					n.Max = f
				}
			}
		}
		if n.Min != nil && n.Max != nil && n.Min.Cmp(n.Max) > 0 {
			return nil, errors.New("minimum exceeds maximum")
		}
	case "boolean", "null":
	default:
		return nil, errors.New("unsupported schema type")
	}
	for _, key := range keys(m) {
		if !allowed[key] {
			return nil, fmt.Errorf("unsupported schema keyword %q", key)
		}
	}
	if enum, exists := m["enum"]; exists {
		list, ok := enum.([]any)
		if !ok || len(list) < 1 || len(list) > 32 || typ == "object" || typ == "array" {
			return nil, errors.New("enum requires 1..32 scalar values")
		}
		for i, v := range list {
			if err := n.check(v, "$"); err != nil {
				return nil, errors.New("enum value violates its schema")
			}
			for _, previous := range list[:i] {
				if equalScalar(previous, v) {
					return nil, errors.New("duplicate enum value")
				}
			}
		}
		n.Enum = list
	}
	return n, nil
}
func (n *Node) size(m map[string]any, minKey, maxKey string, limit int) error {
	n.MaxSize = limit
	for _, key := range []string{minKey, maxKey} {
		if v, exists := m[key]; exists {
			num, ok := v.(json.Number)
			if !ok {
				return errors.New("size limit must be an integer")
			}
			i, err := num.Int64()
			if err != nil || i < 0 || i > int64(limit) {
				return errors.New("size limit outside supported range")
			}
			if key == minKey {
				n.MinSize = int(i)
			} else {
				n.MaxSize = int(i)
			}
		}
	}
	if n.MinSize > n.MaxSize {
		return errors.New("minimum size exceeds maximum")
	}
	return nil
}
func Validate(schema, raw json.RawMessage) error {
	n, err := Parse(schema)
	if err != nil {
		return err
	}
	if n == nil {
		return nil
	}
	v, err := jsonvalue.Decode(raw)
	if err != nil {
		return err
	}
	return n.check(v, "$")
}
func (n *Node) check(v any, path string) error {
	fail := func(reason string) error { return fmt.Errorf("%s: %s", path, reason) }
	switch n.Type {
	case "object":
		m, ok := v.(map[string]any)
		if !ok {
			return fail("expected object")
		}
		for _, key := range keys(n.Required) {
			if _, ok := m[key]; !ok {
				return fail("required property missing: " + key)
			}
		}
		for _, key := range keys(m) {
			child := n.Properties[key]
			if child == nil {
				return fail("undeclared property")
			}
			if err := child.check(m[key], path+"/"+key); err != nil {
				return err
			}
		}
	case "array":
		items, ok := v.([]any)
		if !ok {
			return fail("expected array")
		}
		if len(items) < n.MinSize || len(items) > n.MaxSize {
			return fail("array size outside contract")
		}
		for i, item := range items {
			if err := n.Items.check(item, fmt.Sprintf("%s/%d", path, i)); err != nil {
				return err
			}
		}
	case "string":
		text, ok := v.(string)
		if !ok {
			return fail("expected string")
		}
		size := utf8.RuneCountInString(text)
		if size < n.MinSize || size > n.MaxSize {
			return fail("string length outside contract")
		}
	case "number", "integer":
		num, ok := v.(json.Number)
		if !ok {
			return fail("expected number")
		}
		f, err := number(num)
		if err != nil {
			return fail("number outside supported range")
		}
		if n.Type == "integer" && !f.IsInt() {
			return fail("expected integer")
		}
		if n.Min != nil && f.Cmp(n.Min) < 0 || n.Max != nil && f.Cmp(n.Max) > 0 {
			return fail("number outside contract")
		}
	case "boolean":
		if _, ok := v.(bool); !ok {
			return fail("expected boolean")
		}
	case "null":
		if v != nil {
			return fail("expected null")
		}
	}
	if len(n.Enum) > 0 {
		found := false
		for _, option := range n.Enum {
			if equalScalar(v, option) {
				found = true
				break
			}
		}
		if !found {
			return fail("value outside enum")
		}
	}
	return nil
}
func keys[V any](m map[string]V) []string {
	out := []string{}
	for key := range m {
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}

func number(n json.Number) (*big.Rat, error) {
	text := string(n)
	bad := errors.New("number outside supported range or precision budget")
	if len(text) > 128 {
		return nil, bad
	}
	if i := strings.IndexAny(text, "eE"); i >= 0 {
		exp, err := strconv.Atoi(text[i+1:])
		if err != nil || exp < -308 || exp > 308 {
			return nil, bad
		}
	}
	value, ok := new(big.Rat).SetString(text)
	if !ok {
		return nil, bad
	}
	limit := new(big.Rat).SetInt64(9007199254740991)
	if new(big.Rat).Abs(value).Cmp(limit) > 0 {
		return nil, bad
	}
	return value, nil
}
func equalScalar(a, b any) bool {
	x, ok := a.(json.Number)
	if ok {
		y, yes := b.(json.Number)
		if !yes {
			return false
		}
		rx, ex := number(x)
		ry, ey := number(y)
		return ex == nil && ey == nil && rx.Cmp(ry) == 0
	}
	return a == b
}
