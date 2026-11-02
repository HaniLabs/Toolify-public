package workflow

import (
	"errors"
	"os"
	"path/filepath"
	"time"
)

// Seal fixes the build and validation record before a coordinator selects a
// release. Sealing alone never changes the selected version. A failed later
// state commit can safely retry selection of this already-sealed version.
func (m *Manager) Seal(id string) (Version, error) {
	m.mutation.Lock()
	defer m.mutation.Unlock()
	v, err := m.Get(id)
	if err != nil {
		return v, err
	}
	if !v.Built || !v.Validated || len(v.Validation) < 2 || len(v.Validation) > 20 {
		return v, errors.New("release requires a built version with complete validation")
	}
	repeated := v.ValidationKind == "repeated_capture"
	projected := v.ValidationKind == "projected_json"
	if v.ValidationKind != "" && !repeated && !projected {
		return v, errors.New("release has an unknown validation kind")
	}
	if repeated {
		if err := validateRepeatedCaptureInputs(v.Spec, v.Validation); err != nil {
			return v, err
		}
	}
	if projected {
		if err := validateProjectedInputs(v.Spec, v.Validation); err != nil {
			return v, err
		}
	}
	seen := map[string]bool{}
	for _, c := range v.Validation {
		if (repeated || projected) && c.At.Before(v.Created) {
			return v, errors.New("validation predates workflow version")
		}
		if projected {
			if err := checkProjectedBrokerReport(v.Spec, c.Broker); err != nil {
				return v, err
			}
		}
		if repeated {
			if err := checkRepeatedBrokerReport(v.Spec, c.Broker); err != nil {
				return v, err
			}
		}
		if err := ValidateInput(v.Spec, c.Input); err != nil {
			return v, err
		}
		if err := ValidateOutput(v.Spec, c.Expected); err != nil {
			return v, err
		}
		if err := ValidateOutput(v.Spec, c.Actual); err != nil {
			return v, err
		}
		key := canonical(c.Input)
		if key == "" || (!repeated && seen[key]) || !c.Match || c.At.IsZero() || canonical(c.Expected) == "" || canonical(c.Expected) != canonical(c.Actual) {
			return v, errors.New("release validation record is incomplete or inconsistent")
		}
		seen[key] = true
	}
	dir, _ := m.dir(id)
	source, err := os.ReadFile(filepath.Join(dir, "main.go"))
	if err != nil || hash(source) != v.SourceSHA256 || hash([]byte(v.Spec.Source)) != v.SourceSHA256 {
		return v, errors.New("release source integrity mismatch")
	}
	binary, err := os.ReadFile(filepath.Join(dir, "program"))
	if err != nil || hash(binary) != v.BinarySHA256 {
		return v, errors.New("release binary integrity mismatch")
	}
	if v.SealedAt.IsZero() {
		v.SealedAt = time.Now().UTC()
		if err = m.save(v); err != nil {
			return v, err
		}
	}
	return v, nil
}
