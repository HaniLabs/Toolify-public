package jsonvalue

import (
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"testing"
)

func TestExactComparison(t *testing.T) {
	for _, pair := range [][2]string{
		{`{"n":1.0,"z":0}`, `{"z":-0,"n":1e0}`},
		{`10`, `1000e-2`}, {`-0.0100`, `-1e-2`},
		{`1e999999999999999999999999`, `10e999999999999999999999998`},
		{`[true,null,"x",{"v":2}]`, `[true,null,"x",{"v":2.00}]`},
	} {
		if !Equal([]byte(pair[0]), []byte(pair[1])) {
			t.Errorf("equivalent values differ: %v", pair)
		}
	}
	for _, pair := range [][2]string{
		{`9007199254740992`, `9007199254740993`},
		{`0.1`, `0.10000000000000001`}, {`1e-999999`, `2e-999999`},
		{`1`, `"1"`}, {`false`, `0`}, {`[]`, `null`}, {`[1,2]`, `[2,1]`},
	} {
		if Equal([]byte(pair[0]), []byte(pair[1])) {
			t.Errorf("different values match: %v", pair)
		}
	}
}
func TestComparisonRejectsAmbiguousOrUnboundedJSON(t *testing.T) {
	for _, raw := range []string{
		`{"a":1,"a":2}`, `{"a":1,"\u0061":2}`, `1 1`, `01`, `NaN`, ``,
		string([]byte{'"', 255, '"'}), strings.Repeat("[", 18) + "0" + strings.Repeat("]", 18),
		`"` + strings.Repeat("a", 1<<20) + `"`, "1e" + strings.Repeat("9", 1024),
		"[" + strings.Repeat("0,", 16384) + "0]",
	} {
		if _, err := Canonical([]byte(raw)); err == nil {
			t.Errorf("admitted invalid/overbudget value of %d bytes", len(raw))
		}
		if Equal([]byte(raw), []byte(raw)) {
			t.Fatal("invalid values compare equal")
		}
	}
}

// Independent rational arithmetic checks that decimal shifting never changes the value.
func TestCanonicalAgreesWithRationals(t *testing.T) {
	for n := -125; n <= 125; n++ {
		for e := -8; e <= 8; e++ {
			raw := fmt.Sprintf("%de%d", n, e)
			out, err := Canonical([]byte(raw))
			if err != nil {
				t.Fatal(err)
			}
			a, _ := new(big.Rat).SetString(raw)
			b, ok := new(big.Rat).SetString(string(out))
			if !ok || a.Cmp(b) != 0 || !json.Valid(out) {
				t.Fatalf("changed value %s -> %s", raw, out)
			}
			again, err := Canonical(out)
			if err != nil || string(again) != string(out) {
				t.Fatal("not idempotent")
			}
		}
	}
}
