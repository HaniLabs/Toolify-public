package interactive

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/jsonvalue"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/nativebroker"
)

// JSONOutcome is an owner-declared projection of one independently observed
// JSON value. Paths use literal object keys or canonical decimal array indices.
// The coordinator must establish observation provenance, exact source URL and
// query/input binding; this type does not authorize any operation.
type JSONOutcome struct {
	Fields map[string]JSONField `json:"fields"`
}

type JSONField struct {
	Path []string `json:"path"`
}

// ValidateJSONOutcome rejects ambiguous, unbounded or undeclared projections.
func ValidateJSONOutcome(outcome JSONOutcome) error {
	if len(outcome.Fields) < 1 || len(outcome.Fields) > 32 {
		return errors.New("JSON outcome requires 1..32 fields")
	}
	for name, field := range outcome.Fields {
		if !nativebroker.ValidID(name) || len(name) > 64 || field.Path == nil || len(field.Path) > 12 {
			return errors.New("invalid JSON outcome field or path")
		}
		for _, part := range field.Path {
			if len(part) == 0 || len(part) > 200 {
				return errors.New("JSON path segments must contain 1..200 bytes")
			}
		}
	}
	return nil
}

// ProjectJSON projects an already-authorized, complete JSON source. It rejects
// duplicate object keys and trailing data, preserves exact JSON number tokens,
// and bounds source size, nesting, nodes and output. It does not verify that
// the source was visible or that it corresponds to the caller's input.
func ProjectJSON(outcome JSONOutcome, source json.RawMessage) (json.RawMessage, error) {
	if err := ValidateJSONOutcome(outcome); err != nil {
		return nil, err
	}
	if len(source) == 0 || len(source) > 64<<10 {
		return nil, errors.New("JSON source exceeds 64 KiB")
	}
	if err := jsonvalue.ValidateStringEncoding(source); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(source))
	dec.UseNumber()
	budget := 20000
	root, err := readJSONValue(dec, 0, &budget)
	if err != nil {
		return nil, err
	}
	if _, err = dec.Token(); err != io.EOF {
		return nil, errors.New("trailing or invalid JSON content")
	}
	result := make(map[string]any, len(outcome.Fields))
	for name, field := range outcome.Fields {
		value := root
		for _, part := range field.Path {
			switch container := value.(type) {
			case map[string]any:
				var exists bool
				value, exists = container[part]
				if !exists {
					return nil, fmt.Errorf("missing JSON outcome field %s", name)
				}
			case []any:
				index, e := strconv.Atoi(part)
				if e != nil || index < 0 || strconv.Itoa(index) != part || index >= len(container) {
					return nil, fmt.Errorf("invalid JSON outcome array index for %s", name)
				}
				value = container[index]
			default:
				return nil, fmt.Errorf("JSON outcome path traverses scalar for %s", name)
			}
		}
		result[name] = value
	}
	encoded, err := json.Marshal(result)
	if err != nil || len(encoded) > 64<<10 {
		return nil, errors.New("JSON outcome exceeds 64 KiB")
	}
	return encoded, nil
}

func readJSONValue(dec *json.Decoder, depth int, remaining *int) (any, error) {
	if depth > 32 || *remaining <= 0 {
		return nil, errors.New("JSON source exceeds structure budget")
	}
	*remaining--
	token, err := dec.Token()
	if err != nil {
		return nil, errors.New("invalid JSON source")
	}
	if delimiter, ok := token.(json.Delim); ok {
		switch delimiter {
		case '{':
			object := map[string]any{}
			for dec.More() {
				key, e := dec.Token()
				if e != nil {
					return nil, errors.New("invalid JSON object key")
				}
				name, ok := key.(string)
				if !ok || len(name) > 8192 {
					return nil, errors.New("invalid JSON object key")
				}
				if _, exists := object[name]; exists {
					return nil, errors.New("duplicate JSON object key")
				}
				value, e := readJSONValue(dec, depth+1, remaining)
				if e != nil {
					return nil, e
				}
				object[name] = value
			}
			end, e := dec.Token()
			if e != nil || end != json.Delim('}') {
				return nil, errors.New("unterminated JSON object")
			}
			return object, nil
		case '[':
			array := []any{}
			for dec.More() {
				value, e := readJSONValue(dec, depth+1, remaining)
				if e != nil {
					return nil, e
				}
				array = append(array, value)
			}
			end, e := dec.Token()
			if e != nil || end != json.Delim(']') {
				return nil, errors.New("unterminated JSON array")
			}
			return array, nil
		default:
			return nil, errors.New("unexpected JSON delimiter")
		}
	}
	if text, ok := token.(string); ok && len(text) > 8192 {
		return nil, errors.New("oversized JSON string")
	}
	return token, nil
}
