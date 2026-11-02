package operation

import (
	"testing"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

func TestCandidatesPreserveUncertainty(t *testing.T) {
	ev := func(id, u, kind string) evidence.Event {
		return evidence.Event{ID: id, RunID: "run", Kind: "Network.requestWillBeSent", Data: map[string]any{"url": u, "method": "GET", "resource_type": kind}, Links: []evidence.Link{{ActionID: "click", Status: "inferred"}}}
	}
	c := Discover([]evidence.Event{ev("1", "http://fixture/api?q=blue", "Fetch"), ev("2", "http://fixture/api?q=red", "Fetch"), ev("3", "http://fixture/favicon.ico", "Other")})
	if len(c) != 1 || c[0].Status != "inferred" || len(c[0].VariableParameters) != 1 || len(c[0].Evidence) != 2 {
		t.Fatalf("%+v", c)
	}
}
