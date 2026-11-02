package workflow

import (
	"context"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestValidationCanonicalPreservesNumericDistinctions(t *testing.T) {
	for _, pair := range [][2]string{{`{"n":9007199254740992}`, `{"n":9007199254740993}`}, {`{"n":0.1}`, `{"n":0.10000000000000001}`}} {
		if canonical([]byte(pair[0])) == canonical([]byte(pair[1])) {
			t.Fatal("different outcomes collapsed", pair)
		}
	}
	if canonical([]byte(`{"n":1.0,"z":0}`)) != canonical([]byte(`{"z":-0,"n":1e0}`)) {
		t.Fatal("equivalent numeric representations differ")
	}
	if canonical([]byte(`{"n":1,"n":2}`)) != "" {
		t.Fatal("ambiguous duplicate keys admitted")
	}
}
func TestRealValidationRejectsRoundedOutput(t *testing.T) {
	goBin := os.Getenv("WORKFLOW_TEST_GO")
	if goBin == "" || runtime.GOOS != "darwin" {
		t.Skip("requires local Go sandbox")
	}
	m := Manager{Root: t.TempDir(), Go: goBin}
	spec := typedSpec()
	spec.InputSchema = nil
	spec.OutputSchema = nil
	spec.Source = `package main
import("encoding/json";"os")
func main(){var in map[string]any;json.NewDecoder(os.Stdin).Decode(&in);json.NewEncoder(os.Stdout).Encode(map[string]any{"q":in["q"],"amount":0.1})}`
	v, err := m.Create(spec)
	if err != nil {
		t.Fatal(err)
	}
	v, err = m.Build(context.Background(), v.ID)
	if err != nil {
		t.Fatal(err)
	}
	cases := []Validation{{Input: []byte(`{"q":"one"}`), Expected: []byte(`{"q":"one","amount":0.10000000000000001}`)}, {Input: []byte(`{"q":"two"}`), Expected: []byte(`{"q":"two","amount":0.10000000000000001}`)}}
	v, err = m.Validate(context.Background(), v.ID, cases)
	if err != nil {
		t.Fatal(err)
	}
	if v.Validated || v.Validation[0].Match || v.Validation[1].Match {
		t.Fatal("rounded output accepted as a verified outcome")
	}
	if _, err = m.Seal(v.ID); err == nil {
		t.Fatal("mismatching version sealed")
	}
}

func TestHistoricalRoundedRecordCannotSeal(t *testing.T) {
	m := Manager{Root: t.TempDir()}
	spec := typedSpec()
	spec.InputSchema = nil
	spec.OutputSchema = nil
	v, err := m.Create(spec)
	if err != nil {
		t.Fatal(err)
	}
	v.Built = true
	v.Validated = true
	for _, q := range []string{"one", "two"} {
		v.Validation = append(v.Validation, Validation{Input: []byte(`{"q":"` + q + `"}`), Expected: []byte(`{"n":0.10000000000000001}`), Actual: []byte(`{"n":0.1}`), Match: true, At: time.Now()})
	}
	if err = m.save(v); err != nil {
		t.Fatal(err)
	}
	if _, err = m.Seal(v.ID); err == nil || !strings.Contains(err.Error(), "inconsistent") {
		t.Fatal("old false match record was not rejected", err)
	}
}
func TestRecordValidationUsesExactDistinctInputs(t *testing.T) {
	m := Manager{Root: t.TempDir()}
	spec := typedSpec()
	spec.InputSchema = nil
	spec.OutputSchema = nil
	v, err := m.Create(spec)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{`{"n":1}`, `{"n":1.0}`, `{"n":1.000000000000000001}`} {
		v, err = m.RecordValidation(v.ID, Validation{Input: []byte(raw), Expected: []byte(`1`), Actual: []byte(`1.0`), Match: true, At: time.Now()})
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(v.Validation) != 2 || !v.Validated {
		t.Fatal("equivalent inputs did not replace or distinct inputs collapsed")
	}
	if _, err = m.RecordValidation(v.ID, Validation{Input: []byte(`{"n":2}`), Expected: []byte(`0.1`), Actual: []byte(`0.10000000000000001`), Match: true}); err == nil {
		t.Fatal("false trusted comparison admitted")
	}
}
