package collector

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

func TestHTTPProxyConfigBounds(t *testing.T) {
	for _, origin := range []string{"https://127.0.0.1:443", "http://example.com:80", "http://127.0.0.1", "http://127.0.0.1:80/", "http://user@127.0.0.1:80", "http://0.0.0.0:80", "http://224.1.0.1:80"} {
		if (HTTPProxyConfig{Origins: []string{origin}}).Validate() == nil {
			t.Fatal(origin)
		}
	}
	if e := (HTTPProxyConfig{Origins: []string{"http://127.0.0.1:8080", "http://10.0.2.2:7345"}, EmulatorHostAlias: true}).Validate(); e != nil {
		t.Fatal(e)
	}
}
func TestHTTPProxyProtectedOriginalAndUnknownAttribution(t *testing.T) {
	store, e := evidence.New(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	c := HTTPProxy{Scope: Scope{AccountID: "a", RunID: "r", EnvironmentID: "e", ProcessID: 999}, Store: store, Config: HTTPProxyConfig{Origins: []string{"http://127.0.0.1:80"}}, coverage: evidence.Coverage{Missing: map[string]uint64{}}}
	row := httpProxyFrame{Kind: "flow", Origin: c.Config.Origins[0], FlowID: "12345678-1234-1234-1234-123456789012", Method: "GET", Status: 200, Started: 1, Finished: 2}
	raw := []byte(`{"url":"http://127.0.0.1:80/private-value","password":"hidden-value"}`)
	c.BeginAction("action")
	c.recordHTTP(row, raw)
	c.EndAction("action")
	events := evidenceRows(t, store, "a", evidence.Query{RunID: "r"})
	if len(events) != 1 {
		t.Fatal(events)
	}
	ev := events[0]
	public, _ := json.Marshal(ev)
	if strings.Contains(string(public), "private-value") || strings.Contains(string(public), "hidden-value") || ev.ProcessID != 0 || len(ev.Links) != 1 || ev.Links[0].Status != "inferred" {
		t.Fatal(ev)
	}
	stored, e := store.Raw("a", "r", ev.Artifact)
	if e != nil || string(stored) != string(raw) {
		t.Fatal(e)
	}
	if _, e = store.Raw("other", "r", ev.Artifact); e == nil {
		t.Fatal("cross-account original admitted")
	}
	row.Origin = "http://127.0.0.1:81"
	c.recordHTTP(row, raw)
	if c.coverage.Missing["invalid_flow_scope"] != 1 {
		t.Fatal(c.coverage)
	}
	row.Origin = c.Config.Origins[0]
	c.bytes = 8 << 20
	c.recordHTTP(row, raw)
	if c.coverage.Missing["host_capture_budget"] != 1 {
		t.Fatal(c.coverage)
	}
}
