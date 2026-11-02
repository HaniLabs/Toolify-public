package workflow

import (
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/broker"
)

func TestRepeatedBrokerReportRequiresAuthorizedSuccessfulRead(t *testing.T) {
	spec := Spec{Operations: []string{"read", "other"}, AllowedOrigins: []string{"https://example.com"}}
	event := broker.Audit{Operation: "read", Method: "GET", URL: "https://example.com/api", Network: "public", Status: 200, At: time.Now().UTC()}
	good := func() *broker.Report {
		return &broker.Report{Calls: map[string]int{"read": 1}, Events: []broker.Audit{event}}
	}
	if err := checkRepeatedBrokerReport(spec, good()); err != nil {
		t.Fatalf("valid read from a distinct API path refused: %v", err)
	}
	for _, tc := range []struct {
		name   string
		change func(*broker.Report)
	}{
		{"no calls", func(r *broker.Report) { r.Calls = nil; r.Events = nil }},
		{"no call count", func(r *broker.Report) { r.Calls = nil }},
		{"denied request", func(r *broker.Report) { r.Denied = 1 }},
		{"omitted audit", func(r *broker.Report) { r.Omitted = 1 }},
		{"needs sign in", func(r *broker.Report) { r.NeedsSignIn = true }},
		{"wrong operation", func(r *broker.Report) { r.Events[0].Operation = "unknown"; r.Calls["unknown"] = 1 }},
		{"HEAD is not a data read", func(r *broker.Report) { r.Events[0].Method = "HEAD" }},
		{"wrong origin", func(r *broker.Report) { r.Events[0].URL = "https://other.example/api" }},
		{"query in audit URL", func(r *broker.Report) { r.Events[0].URL += "?q=1" }},
		{"failed response", func(r *broker.Report) { r.Events[0].Status = 503 }},
		{"failed request", func(r *broker.Report) { r.Events[0].Error = "transport failed" }},
		{"missing time", func(r *broker.Report) { r.Events[0].At = time.Time{} }},
		{"unknown network", func(r *broker.Report) { r.Events[0].Network = "other" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := good()
			tc.change(report)
			if err := checkRepeatedBrokerReport(spec, report); err == nil {
				t.Fatal("invalid broker report accepted")
			}
		})
	}
	if err := checkRepeatedBrokerReport(spec, nil); err == nil {
		t.Fatal("missing broker report accepted")
	}
}
