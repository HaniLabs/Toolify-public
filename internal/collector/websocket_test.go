package collector

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

func socketObserver(t *testing.T) *CDP {
	t.Helper()
	s, err := evidence.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return &CDP{Modules: []string{"cdp-websocket"}, Origins: []string{"https://fixture"}, TargetID: "page", TargetType: "page", Scope: Scope{RunID: "run", AccountID: "a", EnvironmentID: "env"}, Store: s, coverage: evidence.Coverage{Missing: map[string]uint64{}}}
}
func socketEvent(method, id string, params map[string]any) packet {
	if params == nil {
		params = map[string]any{}
	}
	params["requestId"] = id
	return packet{Method: "Network.webSocket" + method, Params: params}
}
func socketFrame(id, payload string, opcode float64) packet {
	return socketEvent("FrameReceived", id, map[string]any{"timestamp": 11.0, "response": map[string]any{"opcode": opcode, "mask": false, "payloadData": payload}})
}
func TestWebsocketProtectionClockAndActionProvenance(t *testing.T) {
	c := socketObserver(t)
	c.BeginAction("opening")
	c.observePacket(socketEvent("Created", "socket", map[string]any{"url": "wss://fixture/live?token=private-url"}))
	c.EndAction()
	c.observePacket(socketEvent("WillSendHandshakeRequest", "socket", map[string]any{"timestamp": 10.0, "wallTime": 1000.0, "request": map[string]any{"headers": map[string]any{"X-Custom": "private-header"}}}))
	c.BeginAction("query")
	c.observePacket(socketFrame("socket", `{"query":"blue","nested":{"token":"private-json"}}`, 1))
	c.EndAction()
	c.observePacket(socketFrame("socket", "private-text", 1))
	c.observePacket(socketFrame("socket", "cHJpdmF0ZS1iaW5hcnk=", 2))
	rows := evidenceRows(t, c.Store, "a", evidence.Query{})
	encoded, _ := json.Marshal(rows)
	for _, secret := range []string{"private-", "cHJpdmF0ZS1iaW5hcnk="} {
		if strings.Contains(string(encoded), secret) {
			t.Fatal("secret exposed", string(encoded))
		}
	}
	frame := rows[2]
	if frame.Clock.Normalized.Unix() != 1001 || frame.Clock.UncertaintyMS != -1 {
		t.Fatal(frame.Clock)
	}
	if len(frame.Links) != 1 || frame.Links[0].ActionID != "query" || frame.Links[0].Status != "inferred" || len(rows[3].Links) != 0 {
		t.Fatal("inherited connection action or false causality", rows)
	}
	if frame.Data["payload_json"] == nil || rows[3].Data["payload_json"] != nil || rows[4].Data["payload_json"] != nil {
		t.Fatal("payload exposure policy", rows)
	}
	raw, err := c.Store.Raw("a", "run", frame.Artifact)
	if err != nil || !strings.Contains(string(raw), "private-json") {
		t.Fatal("original lost", err)
	}
	if frame.Data["sha256"] != digest(raw) {
		t.Fatal("protected packet digest does not match")
	}
	if _, err = c.Store.Raw("other", "run", frame.Artifact); err == nil {
		t.Fatal("cross account artifact read")
	}
	c.observePacket(socketEvent("Closed", "socket", map[string]any{"timestamp": 12.0}))
	c.observePacket(socketFrame("socket", `{"late":true}`, 1))
	if c.coverage.Missing["websocket event after close"] != 1 || len(evidenceRows(t, c.Store, "a", evidence.Query{})) != 6 {
		t.Fatal("closed socket accepted")
	}
}
func TestWebsocketScopeAndSharedTargetBudgets(t *testing.T) {
	c := socketObserver(t)
	for _, u := range []string{"wss://fixture.attacker/live", "ws://fixture/live", "wss://user@fixture/live", "https://fixture/live"} {
		c.observePacket(socketEvent("Created", u, map[string]any{"url": u}))
	}
	c.observePacket(socketEvent("Created", "long-url", map[string]any{"url": "wss://fixture/" + strings.Repeat("x", 2048)}))
	c.observePacket(socketEvent("Created", strings.Repeat("r", 257), map[string]any{"url": "wss://fixture/live"}))
	c.observePacket(socketFrame("unknown", `{"unknown":true}`, 1))
	if len(evidenceRows(t, c.Store, "a", evidence.Query{})) != 0 {
		t.Fatal("unadmitted socket recorded")
	}
	c.observePacket(socketEvent("Created", "same", map[string]any{"url": "wss://fixture/live"}))
	child := socketObserver(t)
	child.Store = c.Store
	child.parent = c
	child.sessionID = "child"
	child.TargetID = "worker"
	child.TargetType = "worker"
	child.budget = c.captureBudget()
	child.observePacket(socketEvent("Created", "same", map[string]any{"url": "wss://fixture/live"}))
	child.observePacket(socketFrame("same", `{"from":"worker"}`, 1))
	c.observePacket(socketFrame("same", `{"from":"page"}`, 1))
	for i := 2; i < maxWebsocketConnections; i++ {
		c.observePacket(socketEvent("Created", fmt.Sprint(i), map[string]any{"url": "wss://fixture/live"}))
	}
	child.observePacket(socketEvent("Created", "overflow", map[string]any{"url": "wss://fixture/live"}))
	if child.coverage.Missing["32-websocket connection budget reached"] != 1 || len(child.websockets) != 1 {
		t.Fatal("target budget multiplied")
	}
	rows := evidenceRows(t, c.Store, "a", evidence.Query{Kind: "Network.webSocketFrameReceived"})
	if len(rows) != 2 || rows[0].SessionID != "child" || rows[1].SessionID != "" || rows[0].RequestID != rows[1].RequestID {
		t.Fatal("target identity lost", rows)
	}
	c.captureBudget().websocketEvents = maxWebsocketEvents
	child.observePacket(socketFrame("same", `{"overflow":true}`, 1))
	if child.coverage.Missing["4096-websocket event budget reached"] != 1 {
		t.Fatal("shared event budget ignored")
	}
}
func TestWebsocketPayloadBoundsAndDisabledModule(t *testing.T) {
	c := socketObserver(t)
	c.Modules = []string{"cdp-network"}
	c.observePacket(socketEvent("Created", "off", map[string]any{"url": "wss://fixture/live"}))
	if len(evidenceRows(t, c.Store, "a", evidence.Query{})) != 0 {
		t.Fatal("websockets enabled implicitly")
	}
	c.Modules = []string{"cdp-websocket"}
	c.observePacket(socketEvent("Created", "socket", map[string]any{"url": "wss://fixture/live"}))
	c.observePacket(socketFrame("socket", strings.Repeat("x", maxWebsocketEventBytes), 1))
	c.captureBudget().websocketBytes = maxWebsocketBytes
	c.observePacket(socketFrame("socket", `{"small":true}`, 1))
	rows := evidenceRows(t, c.Store, "a", evidence.Query{Kind: "Network.webSocketFrameReceived"})
	if len(rows) != 2 {
		t.Fatal(rows)
	}
	for _, e := range rows {
		if e.Artifact != "" || e.Data["payload_json"] != nil || e.Data["missing_reason"] == nil {
			t.Fatal("payload budget bypass", e)
		}
	}
	if c.coverage.Missing["websocket event exceeds 1 MiB"] != 1 || c.coverage.Missing["8 MiB websocket artifact budget reached"] != 1 {
		t.Fatal(c.coverage)
	}
	c.stopping = true
	c.observePacket(socketFrame("socket", `{"late":true}`, 1))
	if c.coverage.Missing["events after stop boundary"] != 1 {
		t.Fatal("stop boundary lost")
	}
}
func TestWebsocketAndHTTPShareOneNetworkEnable(t *testing.T) {
	var enabled atomic.Int32
	server := workerServer(t, func(p packet, send func(packet)) {
		if p.Method == "Network.enable" {
			enabled.Add(1)
		}
		reply(p, send, map[string]any{})
	})
	defer server.Close()
	c := socketObserver(t)
	c.Modules = []string{"cdp-websocket", "cdp-network", "cdp-eventsource"}
	c.Endpoint = "ws" + strings.TrimPrefix(server.URL, "http")
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := c.Start(ctx); err != nil {
		t.Fatal(err)
	}
	coverage, err := c.Stop()
	if err != nil {
		t.Fatal(err)
	}
	if enabled.Load() != 1 || coverage.Modules["cdp-network"] != "enabled" || coverage.Modules["cdp-websocket"] != "enabled" || coverage.Modules["cdp-eventsource"] != "enabled" {
		t.Fatal("domain re-enabled", coverage)
	}
}
