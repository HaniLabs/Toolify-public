package workflow

import (
	"encoding/hex"
	"errors"
	"net/url"
	"strings"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/broker"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/jsonvalue"
)

// validateProjectedInputs checks the persisted structural contract. The service
// must authenticate evidence, enforce its freshness and derive expectations
// from protected browser observations before calling the manager.
func validateProjectedInputs(spec Spec, cases []Validation) error {
	decoded, err := hex.DecodeString(spec.JSONOutcomePolicySHA256)
	if spec.Mode != "http" || spec.Transport != "broker" || !spec.ReadOnly || spec.RequiresAuth || len(spec.Operations) != 1 || len(spec.JSONOutcomePolicySHA256) != 64 || err != nil || len(decoded) != 32 || strings.ToLower(spec.JSONOutcomePolicySHA256) != spec.JSONOutcomePolicySHA256 {
		return errors.New("projected JSON validation requires an immutable policy hash and one unauthenticated read-only HTTP operation")
	}
	if len(cases) < 2 || len(cases) > 20 {
		return errors.New("projected JSON validation requires 2..20 cases")
	}
	inputs, refs := map[string]bool{}, map[string]bool{}
	for _, c := range cases {
		input, err := jsonvalue.Canonical(c.Input)
		if err != nil || inputs[string(input)] {
			return errors.New("projected JSON validation requires distinct valid inputs")
		}
		inputs[string(input)] = true
		run, event, ok := strings.Cut(c.OutcomeEvidence, "/")
		if !ok || !evidence.ValidID(run) || !evidence.ValidID(event) || refs[c.OutcomeEvidence] {
			return errors.New("projected JSON validation requires distinct evidence references")
		}
		for _, discovery := range spec.Evidence {
			if strings.HasPrefix(discovery, run+"/") {
				return errors.New("projected JSON validation capture must differ from discovery")
			}
		}
		refs[c.OutcomeEvidence] = true
	}
	return nil
}

// checkProjectedBrokerReport attests one successful operation only. It does
// not attest query/input binding; that is supplied by the service binder.
func checkProjectedBrokerReport(spec Spec, report *broker.Report) error {
	if report == nil || len(spec.Operations) != 1 || report.NeedsSignIn || report.Denied != 0 || report.Omitted != 0 || len(report.Calls) != 1 || report.Calls[spec.Operations[0]] != 1 || len(report.Events) != 1 {
		return errors.New("projected JSON workflow requires exactly one successful broker operation")
	}
	e := report.Events[0]
	u, err := url.Parse(e.URL)
	if err != nil || u.User != nil || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || !has(spec.AllowedOrigins, u.Scheme+"://"+u.Host) || e.Operation != spec.Operations[0] || e.Method != "GET" || e.Status != 200 || e.Error != "" || e.At.IsZero() || (e.Network != "public" && e.Network != "loopback") {
		return errors.New("projected JSON workflow broker audit does not attest the declared successful GET")
	}
	return nil
}
