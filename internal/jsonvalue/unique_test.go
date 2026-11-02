package jsonvalue

import "testing"

func TestCheckUniqueRequest(t *testing.T) {
	for _, tc := range []struct {
		raw string
		ok  bool
	}{
		{`{"input":{"sku":"1","zip":"00100"},"other":{"sku":"2"}}`, true},
		{`{"input":{"sku":"1","sku":"2"}}`, false},
		{`{"input":{"sku":"1","s\u006bu":"2"}}`, false},
		{`{"input":[{"x":1},{"x":2}]}`, true},
		{`{"input":[{"x":1,"x":2}]}`, false},
		{`{"value":1} {"value":2}`, false},
		{`{"value":1e9999}`, true},
	} {
		if got := CheckUnique([]byte(tc.raw)) == nil; got != tc.ok {
			t.Fatalf("%s: got %v want %v", tc.raw, got, tc.ok)
		}
	}
}
