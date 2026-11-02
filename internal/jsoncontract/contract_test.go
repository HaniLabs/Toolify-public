package jsoncontract

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/jsonvalue"
)

func TestTypedNestedContract(t *testing.T) {
	schema := json.RawMessage(`{"type":"object","properties":{"query":{"type":"string","minLength":1,"maxLength":5},"items":{"type":"array","maxItems":2,"items":{"type":"integer","minimum":0,"maximum":10}},"mode":{"type":"string","enum":["a","b"]}},"required":["query","items"],"additionalProperties":false}`)
	for _, raw := range []string{`{"query":"é😊","items":[0,1e1]}`, `{"query":"blue","items":[],"mode":"a"}`} {
		if err := Validate(schema, []byte(raw)); err != nil {
			t.Fatal(raw, err)
		}
	}
	for _, raw := range []string{`{}`, `{"query":"toolong","items":[]}`, `{"query":null,"items":[]}`, `{"query":"ok","items":[1,2,3]}`, `{"query":"ok","items":[1.00000000000000001]}`, `{"query":"ok","items":[11]}`, `{"query":"ok","items":[],"mode":"c"}`, `{"query":"ok","items":[],"extra":"secret-do-not-echo"}`, `{"query":"ok","query":"dup","items":[]}`, `{"query":"ok","items":[]} {}`} {
		err := Validate(schema, []byte(raw))
		if err == nil {
			t.Fatal("admitted", raw)
		}
		if strings.Contains(err.Error(), "secret-do-not-echo") {
			t.Fatal("error copied input")
		}
	}
}
func TestRejectUnsupportedOrAmbiguousSchemas(t *testing.T) {
	for _, raw := range []string{`null`, `{}`, `{"type":["string","null"]}`, `{"type":"string","pattern":".*"}`, `{"type":"object"}`, `{"type":"object","properties":{},"additionalProperties":true}`, `{"type":"object","properties":{},"required":["x"],"additionalProperties":false}`, `{"type":"integer","minimum":2,"maximum":1}`, `{"type":"array","items":{"type":"string"},"maxItems":5000}`, `{"type":"string","enum":[1]}`, `{"type":"integer","enum":[1,1.0]}`, `{"type":"number","minimum":1e999999}`, `{"type":"number","enum":[1e-99999]}`, `{"type":"string","type":"number"}`} {
		if _, err := Parse([]byte(raw)); err == nil {
			t.Fatal("accepted schema", raw)
		}
	}
	schema := `{"type":"string"}`
	for i := 0; i < 10; i++ {
		schema = `{"type":"array","items":` + schema + `}`
	}
	if _, err := Parse([]byte(schema)); err == nil {
		t.Fatal("depth budget")
	}
	if _, err := Parse([]byte(strings.Repeat(" ", 33<<10))); err == nil {
		t.Fatal("schema byte budget")
	}
}
func TestExactNumbersAndValueBudgets(t *testing.T) {
	schema := json.RawMessage(`{"type":"number","minimum":0.1,"maximum":1,"enum":[0.1,1]}`)
	for _, value := range []string{"0.10", "1e0"} {
		if err := Validate(schema, []byte(value)); err != nil {
			t.Fatal(err)
		}
	}
	for _, value := range []string{"0.099999999999999999", "1.000000000000000001", "1e999999", "1e-99999"} {
		if err := Validate(schema, []byte(value)); err == nil {
			t.Fatal(value)
		}
	}
	if err := Validate([]byte(`{"type":"string"}`), []byte{'"', 0xff, '"'}); err == nil {
		t.Fatal("invalid UTF-8")
	}
	if _, err := jsonvalue.Decode([]byte(strings.Repeat("[", 18) + "0" + strings.Repeat("]", 18))); err == nil {
		t.Fatal("value depth")
	}
	if err := Validate(nil, []byte(`legacy unchecked`)); err != nil {
		t.Fatal("absent contract changed legacy path")
	}
}
