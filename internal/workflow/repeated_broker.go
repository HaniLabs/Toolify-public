package workflow

import (
	"errors"
	"net/url"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/broker"
)

// checkRepeatedBrokerReport proves only that the saved program completed at
// least one authorized GET. It cannot prove that the program used the response
// to construct its output, or that the endpoint corresponds to the page.
func checkRepeatedBrokerReport(spec Spec, report *broker.Report) error {
	bad := errors.New("repeated capture workflow requires a successful authorized broker GET")
	if report == nil || report.NeedsSignIn || report.Denied != 0 || report.Omitted != 0 {
		return bad
	}
	for _, event := range report.Events {
		if !has(spec.Operations, event.Operation) || report.Calls[event.Operation] < 1 || event.Method != "GET" || event.Status < 200 || event.Status >= 300 || event.Error != "" || event.At.IsZero() || (event.Network != "public" && event.Network != "loopback") {
			continue
		}
		u, err := url.Parse(event.URL)
		if err == nil && u.User == nil && u.Host != "" && u.RawQuery == "" && u.Fragment == "" && has(spec.AllowedOrigins, u.Scheme+"://"+u.Host) {
			return nil
		}
	}
	return bad
}
