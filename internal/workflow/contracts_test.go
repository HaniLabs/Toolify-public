package workflow

import (
	"context"
	"encoding/json"
	"os"
	"runtime"
	"strings"
	"testing"
)

var typedInput = json.RawMessage(`{"type":"object","properties":{"q":{"type":"string","minLength":1,"maxLength":20}},"required":["q"],"additionalProperties":false}`)
var typedOutput = json.RawMessage(`{"type":"object","properties":{"q":{"type":"string"},"count":{"type":"integer","minimum":0}},"required":["q","count"],"additionalProperties":false}`)

func typedSpec() Spec {
	return Spec{Name: "typed", AccountID: "a", Mode: "http", ReadOnly: true, TimeoutSeconds: 3, Evidence: []string{"run/event"}, AllowedOrigins: []string{"http://127.0.0.1:7320"}, InputSchema: typedInput, OutputSchema: typedOutput, Source: `package main
import("encoding/json";"os")
func main(){var input struct{Q string};json.NewDecoder(os.Stdin).Decode(&input);var count any=1;if input.Q=="bad"{count="wrong"};json.NewEncoder(os.Stdout).Encode(map[string]any{"q":input.Q,"count":count})}`}
}
func TestContractPersistenceAndAdmission(t *testing.T) {
	m := Manager{Root: t.TempDir()}
	spec := typedSpec()
	spec.OutputSchema = nil
	if _, err := m.Create(spec); err == nil {
		t.Fatal("partial contract")
	}
	spec = typedSpec()
	v, err := m.Create(spec)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := m.Get(v.ID)
	if err != nil || canonical(loaded.Spec.InputSchema) != canonical(spec.InputSchema) {
		t.Fatal(loaded, err)
	}
	if err = ValidateInput(loaded.Spec, []byte(`{"q":1}`)); err == nil {
		t.Fatal("wrong input type")
	}
	if _, err = m.RecordValidation(v.ID, Validation{Input: []byte(`{"q":"one"}`), Expected: []byte(`{"q":"one","count":1}`), Actual: []byte(`{"q":"one","count":"1"}`), Match: true}); err == nil {
		t.Fatal("invalid successful validation record")
	}
}
func TestRealTypedExecutionAndRelease(t *testing.T) {
	goBin := os.Getenv("WORKFLOW_TEST_GO")
	if goBin == "" || runtime.GOOS != "darwin" {
		t.Skip("requires local macOS Go sandbox")
	}
	m := Manager{Root: t.TempDir(), Go: goBin}
	v, err := m.Create(typedSpec())
	if err != nil {
		t.Fatal(err)
	}
	v, err = m.Build(context.Background(), v.ID)
	if err != nil {
		t.Fatal(err)
	}
	cases := []Validation{{Input: []byte(`{"q":"one"}`), Expected: []byte(`{"q":"one","count":1}`)}, {Input: []byte(`{"q":"two"}`), Expected: []byte(`{"q":"two","count":1}`)}}
	v, err = m.Validate(context.Background(), v.ID, cases)
	if err != nil || !v.Validated {
		t.Fatal(v, err)
	}
	if _, err = m.Seal(v.ID); err != nil {
		t.Fatal(err)
	}
	if r, err := m.Run(context.Background(), v.ID, []byte(`{"q":"bad"}`), false); err == nil || !strings.Contains(err.Error(), "output contract") || r.Output != nil || r.Execution == nil {
		t.Fatal(r, err)
	}
	if r, err := m.Run(context.Background(), v.ID, []byte(`{"q":123}`), false); err == nil || !strings.Contains(err.Error(), "input contract") || r.Execution != nil {
		t.Fatal(r, err)
	}
	if _, err = m.Run(context.Background(), v.ID, []byte(`{"q":"good"}`), false); err != nil {
		t.Fatal(err)
	}
}
