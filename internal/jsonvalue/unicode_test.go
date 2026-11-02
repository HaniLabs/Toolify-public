package jsonvalue

import "testing"

func TestJSONUnicodeStringEncoding(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  []byte
		ok   bool
	}{
		{"valid utf8", []byte(`{"value":"café 😀"}`), true},
		{"valid surrogate pair", []byte(`{"value":"\uD83d\uDE00"}`), true},
		{"literal escaped backslash", []byte(`{"value":"\\ud800"}`), true},
		{"escaped quote before pair", []byte(`{"value":"\"\ud83d\ude00"}`), true},
		{"invalid utf8 value", append(append([]byte(`{"value":"`), 0xff), []byte(`"}`)...), false},
		{"invalid utf8 key", append(append([]byte(`{"`), 0xff), []byte(`":1}`)...), false},
		{"unpaired high", []byte(`{"value":"\ud800"}`), false},
		{"unpaired low", []byte(`{"value":"\udc00"}`), false},
		{"high followed by scalar", []byte(`{"value":"\ud800\u0061"}`), false},
		{"high followed by literal backslash", []byte(`{"value":"\ud800\\udc00"}`), false},
		{"unpaired key", []byte(`{"\ud800":1}`), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := CheckUnique(tc.raw) == nil; got != tc.ok {
				t.Fatalf("CheckUnique success %v, want %v", got, tc.ok)
			}
			if _, err := Decode(tc.raw); (err == nil) != tc.ok {
				t.Fatalf("Decode error %v, want success %v", err, tc.ok)
			}
		})
	}
	if !Equal([]byte(`"\ud83d\ude00"`), []byte(`"😀"`)) {
		t.Fatal("valid surrogate pair must equal its UTF-8 character")
	}
	if Equal([]byte(`"\ud800"`), []byte(`"\ufffd"`)) {
		t.Fatal("unpaired surrogate must not compare equal to replacement character")
	}
}
