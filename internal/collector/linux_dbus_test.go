package collector

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/spaces"
)

func TestDBusEvidenceProtectsPayloadAndAssociatesOnlyProtocolSerials(t *testing.T) {
	store, err := evidence.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	c := LinuxDBus{Store: store, Scope: Scope{RunID: "run", AccountID: "a", EnvironmentID: "env", ProcessID: 42}, Binding: spaces.Binding{ProcessID: 42, ProcessStart: "123", BootID: "boot", Space: "local:test"}, bus: strings.Repeat("a", 32), names: map[string]bool{":1.2": true}, calls: map[string]string{}, coverage: evidence.Coverage{Missing: map[string]uint64{}}}
	row := dbusFrame{Kind: "message", Bus: c.bus, PID: 42, Start: "123", Epoch: 1792680000, Type: "method_call", Sender: ":1.2", Destination: "org.example.Private", Serial: 7, Raw: `{"private":"payload-secret"}`, Received: time.Now().UTC(), Action: "click"}
	c.record(row)
	row.Type = "method_return"
	row.Sender = ":1.3"
	row.Destination = ":1.2"
	row.Serial = 9
	row.ReplySerial = 7
	c.record(row)
	events := evidenceRows(t, store, "a", evidence.Query{RunID: "run", ProcessID: 42})
	if len(events) != 2 {
		t.Fatal(events)
	}
	var call, reply evidence.Event
	for _, ev := range events {
		if ev.Data["message_type"] == "method_call" {
			call = ev
		} else {
			reply = ev
		}
	}
	if reply.Data["request_evidence_ref"] != "run/"+call.ID || reply.RequestID != call.RequestID || call.RequestID == "" {
		t.Fatal("serial relation lost", events)
	}
	for _, ev := range events {
		data, _ := json.Marshal(ev)
		if strings.Contains(string(data), "payload-secret") || strings.Contains(string(data), "org.example.Private") {
			t.Fatal("raw material exposed", ev)
		}
		if ev.SessionID != "boot" || ev.Clock.UncertaintyMS != -1 || len(ev.Links) != 1 || ev.Links[0].Status != "inferred" {
			t.Fatal("scope or uncertainty lost", ev)
		}
		raw, e := store.Raw("a", "run", ev.Artifact)
		if e != nil || !strings.Contains(string(raw), "payload-secret") {
			t.Fatal("raw evidence lost", e)
		}
		if _, e = store.Raw("b", "run", ev.Artifact); e == nil {
			t.Fatal("cross-account read")
		}
	}
	row.ReplySerial = 999
	c.record(row)
	if c.coverage.Events != 3 {
		t.Fatal(c.coverage)
	}
	for _, ev := range evidenceRows(t, store, "a", evidence.Query{RequestID: c.bus + "/:1.2/999"}) {
		if ev.Data["request_missing"] != true || ev.Data["request_evidence_ref"] != nil {
			t.Fatal("unobserved request fabricated", ev)
		}
	}
	row.Start = "different"
	c.record(row)
	row.Start = "123"
	row.Sender = ":1.99"
	row.Destination = ":1.100"
	c.record(row)
	if c.coverage.Missing["invalid_message_scope"] != 2 {
		t.Fatal("unbound message accepted", c.coverage)
	}
	row.Destination = ":1.2"
	c.bytes = 8 << 20
	c.record(row)
	if c.coverage.Missing["host_capture_budget"] != 1 || c.coverage.Events != 3 {
		t.Fatal("budget bypass", c.coverage)
	}
}
