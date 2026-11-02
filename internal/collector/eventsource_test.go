package collector

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

func sseRequest(id, url string) packet {
	return packet{Method: "Network.requestWillBeSent", Params: map[string]any{"requestId": id, "type": "EventSource", "timestamp": 10.0, "wallTime": 1000.0, "request": map[string]any{"url": url, "headers": map[string]any{"Authorization": "private-header"}}}}
}
func sseResponse(id, url string) packet {
	return packet{Method: "Network.responseReceived", Params: map[string]any{"requestId": id, "type": "EventSource", "timestamp": 10.5, "response": map[string]any{"url": url, "status": 200.0, "mimeType": "text/event-stream"}}}
}
func sseMessage(id, payload string) packet {
	return packet{Method: "Network.eventSourceMessageReceived", Params: map[string]any{"requestId": id, "timestamp": 11.0, "eventName": "private-name", "eventId": "private-id", "data": payload}}
}
func sseObserver(t *testing.T) *CDP {
	c := socketObserver(t)
	c.Modules = []string{"cdp-eventsource"}
	return c
}
func TestEventSourceProtectedMessagesAndTiming(t *testing.T) {
	c := sseObserver(t)
	c.BeginAction("opening")
	c.observePacket(sseRequest("r", "https://fixture/live?token=private-url"))
	c.EndAction()
	c.observePacket(sseResponse("r", "https://fixture/live?token=private-url"))
	c.BeginAction("observing")
	c.observePacket(sseMessage("r", `{"query":"blue","password":"private-secret"}`))
	c.EndAction()
	c.observePacket(sseMessage("r", "private-text"))
	rows := evidenceRows(t, c.Store, "a", evidence.Query{})
	if len(rows) != 4 {
		t.Fatal(rows)
	}
	encoded, _ := json.Marshal(rows)
	if strings.Contains(string(encoded), "private-") {
		t.Fatal("secret in searchable evidence", string(encoded))
	}
	if rows[2].Clock.Normalized.Unix() != 1001 || rows[2].Clock.UncertaintyMS != -1 {
		t.Fatal(rows[2].Clock)
	}
	if len(rows[2].Links) != 1 || rows[2].Links[0].ActionID != "observing" || rows[2].Links[0].Status != "inferred" || len(rows[3].Links) != 0 {
		t.Fatal("connection action incorrectly inherited", rows)
	}
	if rows[2].Data["payload_json"] == nil || rows[3].Data["payload_json"] != nil {
		t.Fatal("payload policy", rows)
	}
	raw, e := c.Store.Raw("a", "run", rows[2].Artifact)
	if e != nil || !strings.Contains(string(raw), "private-secret") || rows[2].Data["sha256"] != digest(raw) {
		t.Fatal("protected original unavailable", e)
	}
	if _, e = c.Store.Raw("other", "run", rows[2].Artifact); e == nil {
		t.Fatal("cross-account original exposed")
	}
	c.observePacket(packet{Method: "Network.loadingFailed", Params: map[string]any{"requestId": "r", "timestamp": 12.0, "errorText": "private-error", "canceled": true}})
	c.observePacket(sseMessage("r", `{"late":true}`))
	if c.coverage.Missing["eventsource message after close or rejected redirect"] != 1 {
		t.Fatal(c.coverage)
	}
}
func TestEventSourceAdmissionRedirectAndOptOut(t *testing.T) {
	c := sseObserver(t)
	c.Modules = []string{"cdp-network"}
	c.observePacket(sseMessage("r", "ignored"))
	if len(evidenceRows(t, c.Store, "a", evidence.Query{})) != 0 {
		t.Fatal("implicit message capture")
	}
	c.Modules = []string{"cdp-eventsource"}
	c.observePacket(sseMessage("missing", "ignored"))
	c.observePacket(sseRequest("r", "https://fixture/live"))
	c.observePacket(sseMessage("r", "too early"))
	c.observePacket(sseResponse("r", "https://fixture/live"))
	c.observePacket(sseRequest("r", "https://elsewhere/live"))
	c.observePacket(sseMessage("r", "redirect leaked"))
	c.observePacket(sseRequest("bad", "https://fixture/bad"))
	response := sseResponse("bad", "https://fixture/bad")
	response.Params["response"].(map[string]any)["mimeType"] = "application/json"
	c.observePacket(response)
	c.observePacket(sseMessage("bad", "bad mime"))
	if len(evidenceRows(t, c.Store, "a", evidence.Query{Kind: "Network.eventSourceMessageReceived"})) != 0 {
		t.Fatal("unadmitted payload")
	}
	for _, reason := range []string{"eventsource message without admitted request", "eventsource message before accepted response", "eventsource request origin not configured", "eventsource response rejected"} {
		if c.coverage.Missing[reason] != 1 {
			t.Fatal(reason, c.coverage)
		}
	}
	c.observePacket(sseRequest("r", "https://fixture/again"))
	c.observePacket(sseResponse("r", "https://fixture/again"))
	c.observePacket(sseMessage("r", `{"fresh":true}`))
	if len(evidenceRows(t, c.Store, "a", evidence.Query{Kind: "Network.eventSourceMessageReceived"})) != 1 {
		t.Fatal("new admitted request unavailable")
	}
	c.stopping = true
	c.observePacket(sseMessage("r", "after stop"))
	if c.coverage.Missing["events after stop boundary"] != 1 {
		t.Fatal(c.coverage)
	}
}
func TestEventSourceBudgetsSharedAcrossTargets(t *testing.T) {
	c := sseObserver(t)
	child := sseObserver(t)
	child.Store = c.Store
	child.parent = c
	child.sessionID = "child"
	child.TargetID = "worker"
	child.TargetType = "worker"
	child.budget = c.captureBudget()
	for _, target := range []*CDP{c, child} {
		target.observePacket(sseRequest("same", "https://fixture/live"))
		target.observePacket(sseResponse("same", "https://fixture/live"))
		target.observePacket(sseMessage("same", `{"ok":true}`))
	}
	rows := evidenceRows(t, c.Store, "a", evidence.Query{Kind: "Network.eventSourceMessageReceived"})
	if len(rows) != 2 || rows[0].SessionID == rows[1].SessionID || rows[0].RequestID != rows[1].RequestID {
		t.Fatal("target identities lost", rows)
	}
	for i := 2; i < 32; i++ {
		c.observePacket(sseRequest(fmt.Sprint(i), "https://fixture/live"))
	}
	child.observePacket(sseRequest("overflow", "https://fixture/live"))
	if child.coverage.Missing["32-eventsource request budget reached"] != 1 {
		t.Fatal("request budget multiplied")
	}
	c.observePacket(sseMessage("same", strings.Repeat("x", 1<<20)))
	c.captureBudget().eventsourceBytes = 8 << 20
	child.observePacket(sseMessage("same", `{"small":true}`))
	rows = evidenceRows(t, c.Store, "a", evidence.Query{Kind: "Network.eventSourceMessageReceived"})
	for _, row := range rows[2:] {
		if row.Artifact != "" || row.Data["payload_json"] != nil || row.Data["missing_reason"] == nil {
			t.Fatal("artifact budget bypass", row)
		}
	}
	c.captureBudget().eventsourceEvents = 4096
	child.observePacket(sseMessage("same", "overflow"))
	if child.coverage.Missing["4096-eventsource record budget reached"] != 1 {
		t.Fatal("record budget multiplied")
	}
}

func TestEventSourceRedirectOtherRequiresExactObservedChain(t *testing.T) {
	c := sseObserver(t)
	c.observePacket(sseRequest("r", "https://fixture/start"))
	redirect := sseRequest("r", "https://fixture/next")
	redirect.Params["type"] = "Other"
	redirect.Params["redirectResponse"] = map[string]any{"url": "https://fixture/start"}
	c.observePacket(redirect)
	response := sseResponse("r", "https://fixture/next")
	response.Params["type"] = "Other"
	c.observePacket(response)
	c.observePacket(sseMessage("r", `{"redirected":true}`))
	if len(evidenceRows(t, c.Store, "a", evidence.Query{Kind: "Network.eventSourceMessageReceived"})) != 1 {
		t.Fatal("observed same-origin redirect unavailable")
	}
	redirect.Params["redirectResponse"] = map[string]any{"url": "https://not-the-prior-url"}
	c.observePacket(redirect)
	c.observePacket(response)
	c.observePacket(sseMessage("r", "must be omitted"))
	if len(evidenceRows(t, c.Store, "a", evidence.Query{Kind: "Network.eventSourceMessageReceived"})) != 1 {
		t.Fatal("unrelated redirect reused request authority")
	}
	c.observePacket(sseRequest("new", "https://fixture/plain"))
	response = sseResponse("new", "https://fixture/plain")
	response.Params["type"] = "Other"
	c.observePacket(response)
	c.observePacket(sseMessage("new", "not an admitted redirect"))
	if len(evidenceRows(t, c.Store, "a", evidence.Query{Kind: "Network.eventSourceMessageReceived"})) != 1 {
		t.Fatal("unredirected Other response admitted")
	}
}
