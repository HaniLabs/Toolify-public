package jsonvalue

import (
	"errors"
	"unicode/utf8"
)

// ValidateStringEncoding rejects malformed UTF-8 and unpaired escaped UTF-16
// surrogates before encoding/json can replace them with U+FFFD. It validates
// only string encoding; callers must separately validate JSON syntax and bound
// the input size. The scan runs in linear time without allocating per value.
func ValidateStringEncoding(raw []byte) error {
	invalid := errors.New("invalid JSON string encoding")
	if !utf8.Valid(raw) {
		return invalid
	}
	hex4 := func(b []byte) (uint16, bool) {
		if len(b) < 4 {
			return 0, false
		}
		var value uint16
		for _, c := range b[:4] {
			value <<= 4
			switch {
			case c >= '0' && c <= '9':
				value |= uint16(c - '0')
			case c >= 'a' && c <= 'f':
				value |= uint16(c-'a') + 10
			case c >= 'A' && c <= 'F':
				value |= uint16(c-'A') + 10
			default:
				return 0, false
			}
		}
		return value, true
	}
	inString := false
	for i := 0; i < len(raw); i++ {
		if !inString {
			if raw[i] == '"' {
				inString = true
			}
			continue
		}
		if raw[i] == '"' {
			inString = false
			continue
		}
		if raw[i] != '\\' {
			continue
		}
		i++
		if i >= len(raw) {
			return invalid
		}
		if raw[i] != 'u' {
			continue // The JSON parser validates the escape itself.
		}
		code, ok := hex4(raw[i+1:])
		if !ok {
			return invalid
		}
		i += 4
		if code >= 0xdc00 && code <= 0xdfff {
			return invalid
		}
		if code >= 0xd800 && code <= 0xdbff {
			if i+6 >= len(raw) || raw[i+1] != '\\' || raw[i+2] != 'u' {
				return invalid
			}
			low, ok := hex4(raw[i+3:])
			if !ok || low < 0xdc00 || low > 0xdfff {
				return invalid
			}
			i += 6
		}
	}
	return nil
}
