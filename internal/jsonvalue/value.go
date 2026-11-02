// Package jsonvalue compares bounded JSON values without floating point conversion.
package jsonvalue

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"strings"
)

// Decode preserves numeric tokens and rejects duplicate members and trailing values.
func Decode(raw []byte) (any, error) {
	if len(raw) > 1<<20 {
		return nil, errors.New("value exceeds JSON byte/encoding budget")
	}
	if err := ValidateStringEncoding(raw); err != nil {
		return nil, err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	nodes := 0
	var read func(int) (any, error)
	read = func(depth int) (any, error) {
		nodes++
		if nodes > 16384 || depth > 16 {
			return nil, errors.New("JSON depth/node budget exceeded")
		}
		token, err := d.Token()
		if err != nil {
			return nil, errors.New("invalid JSON")
		}
		delim, ok := token.(json.Delim)
		if !ok {
			return token, nil
		}
		switch delim {
		case '{':
			m := map[string]any{}
			for d.More() {
				k, err := d.Token()
				if err != nil {
					return nil, errors.New("invalid JSON object")
				}
				key, ok := k.(string)
				if !ok {
					return nil, errors.New("invalid JSON property")
				}
				if _, exists := m[key]; exists {
					return nil, errors.New("duplicate JSON property")
				}
				v, err := read(depth + 1)
				if err != nil {
					return nil, err
				}
				m[key] = v
			}
			end, err := d.Token()
			if err != nil || end != json.Delim('}') {
				return nil, errors.New("invalid JSON object")
			}
			return m, nil
		case '[':
			values := []any{}
			for d.More() {
				v, err := read(depth + 1)
				if err != nil {
					return nil, err
				}
				values = append(values, v)
			}
			end, err := d.Token()
			if err != nil || end != json.Delim(']') {
				return nil, errors.New("invalid JSON array")
			}
			return values, nil
		default:
			return nil, errors.New("invalid JSON delimiter")
		}
	}
	v, err := read(0)
	if err != nil {
		return nil, err
	}
	if _, err = d.Token(); err != io.EOF {
		return nil, errors.New("more than one JSON value")
	}
	return v, nil
}

// Canonical returns a comparison key, not a replacement for execution payloads.
// Object order is irrelevant; array order and JSON types remain significant.
func Canonical(raw []byte) ([]byte, error) {
	v, err := Decode(raw)
	if err != nil {
		return nil, err
	}
	v, err = normalize(v)
	if err != nil {
		return nil, err
	}
	return json.Marshal(v)
}
func Equal(a, b []byte) bool {
	x, err := Canonical(a)
	if err != nil {
		return false
	}
	y, err := Canonical(b)
	return err == nil && bytes.Equal(x, y)
}
func normalize(v any) (any, error) {
	switch x := v.(type) {
	case json.Number:
		s := string(x)
		if len(s) > 1024 {
			return nil, errors.New("JSON number exceeds precision budget")
		}
		sign := ""
		if strings.HasPrefix(s, "-") {
			sign = "-"
			s = s[1:]
		}
		exp := new(big.Int)
		if i := strings.IndexAny(s, "eE"); i >= 0 {
			if _, ok := exp.SetString(s[i+1:], 10); !ok {
				return nil, errors.New("invalid JSON exponent")
			}
			s = s[:i]
		}
		if i := strings.IndexByte(s, '.'); i >= 0 {
			exp.Sub(exp, big.NewInt(int64(len(s)-i-1)))
			s = s[:i] + s[i+1:]
		}
		s = strings.TrimLeft(s, "0")
		if s == "" {
			return json.Number("0"), nil
		}
		digits := strings.TrimRight(s, "0")
		exp.Add(exp, big.NewInt(int64(len(s)-len(digits))))
		result := sign + digits
		if exp.Sign() != 0 {
			result += "e" + exp.String()
		}
		return json.Number(result), nil
	case map[string]any:
		for k, child := range x {
			n, e := normalize(child)
			if e != nil {
				return nil, e
			}
			x[k] = n
		}
	case []any:
		for i, child := range x {
			n, e := normalize(child)
			if e != nil {
				return nil, e
			}
			x[i] = n
		}
	}
	return v, nil
}
