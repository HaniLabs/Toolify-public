package jsonvalue

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

// CheckUnique rejects duplicate JSON object keys without changing number
// tokens or applying the smaller comparison-value size and depth budgets. It
// is intended for bounded ingress envelopes. Callers enforce their byte limit.
func CheckUnique(raw []byte) error {
	if len(raw) == 0 || len(raw) > 2<<20 {
		return errors.New("JSON request exceeds byte limit")
	}
	if err := ValidateStringEncoding(raw); err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var read func(int) error
	read = func(depth int) error {
		if depth > 128 {
			return errors.New("JSON request exceeds depth limit")
		}
		token, err := d.Token()
		if err != nil {
			return err
		}
		delim, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for d.More() {
				key, err := d.Token()
				name, ok := key.(string)
				if err != nil || !ok || seen[name] {
					return errors.New("invalid or duplicate JSON property")
				}
				seen[name] = true
				if err := read(depth + 1); err != nil {
					return err
				}
			}
			end, err := d.Token()
			if err != nil || end != json.Delim('}') {
				return errors.New("unterminated JSON object")
			}
			return nil
		case '[':
			for d.More() {
				if err := read(depth + 1); err != nil {
					return err
				}
			}
			end, err := d.Token()
			if err != nil || end != json.Delim(']') {
				return errors.New("unterminated JSON array")
			}
			return nil
		default:
			return errors.New("unexpected JSON delimiter")
		}
	}
	if err := read(0); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("trailing JSON value")
	}
	return nil
}
