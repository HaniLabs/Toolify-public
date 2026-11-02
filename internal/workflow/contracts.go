package workflow

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/jsoncontract"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/jsonvalue"
)

func CheckContracts(s Spec) error {
	if (len(s.InputSchema) == 0) != (len(s.OutputSchema) == 0) {
		return errors.New("input_schema and output_schema must be declared together")
	}
	for _, item := range []struct {
		name string
		raw  json.RawMessage
	}{{"input_schema", s.InputSchema}, {"output_schema", s.OutputSchema}} {
		if _, err := jsoncontract.Parse(item.raw); err != nil {
			return fmt.Errorf("%s: %w", item.name, err)
		}
	}
	return nil
}
func ValidateInput(s Spec, input json.RawMessage) error {
	if _, err := jsonvalue.Canonical(input); err != nil {
		return errors.New("input must be bounded JSON")
	}
	if err := jsoncontract.Validate(s.InputSchema, input); err != nil {
		return fmt.Errorf("input contract: %w", err)
	}
	return nil
}
func ValidateOutput(s Spec, output json.RawMessage) error {
	if _, err := jsonvalue.Canonical(output); err != nil {
		return errors.New("output must be bounded JSON")
	}
	if err := jsoncontract.Validate(s.OutputSchema, output); err != nil {
		return fmt.Errorf("output contract: %w", err)
	}
	return nil
}
