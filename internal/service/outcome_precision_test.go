package service

import (
	"strings"
	"testing"
)

func TestOutcomeComparisonPreservesExactNumbers(t *testing.T) {
	snapshot := []byte(`{"amount":0.10000000000000001}`)
	if equalJSON(snapshot, []byte(`{"amount":0.1}`)) {
		t.Fatal("different JSON text outcome accepted")
	}
	if !equalJSON(snapshot, []byte(`{"amount":0.10000000000000001}`)) {
		t.Fatal("exact JSON text outcome rejected")
	}
	if !equalJSON([]byte(`{"n":1.0}`), []byte(`{"n":1e0}`)) {
		t.Fatal("numeric equivalence rejected")
	}
	if equalJSON([]byte(`{"n":1,"n":2}`), []byte(`{"n":2}`)) {
		t.Fatal("duplicate member outcome admitted")
	}
}

func TestNativeJSONSerializationPreservesNumericTokens(t *testing.T) {
	raw := []byte(`{"integer":10,"decimal":0.10000000000000001}`)
	out, err := canonicalDBusJSON(raw)
	if err != nil || !strings.Contains(string(out), `"integer":10`) || !strings.Contains(string(out), `"decimal":0.10000000000000001`) {
		t.Fatal("wire numeric representation changed", string(out), err)
	}
	if _, err = canonicalDBusJSON([]byte(`{"n":1,"n":2}`)); err == nil {
		t.Fatal("ambiguous native outcome admitted")
	}
	if !sameDBusJSON([]byte(`{"n":1.0}`), []byte(`{"n":1e0}`)) {
		t.Fatal("native equivalent decimals differ")
	}
}
