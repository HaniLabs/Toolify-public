package collector

import (
	"context"
	"encoding/json"
	"github.com/gorilla/websocket"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

func TestObserverLifecycleAndBodyFlush(t *testing.T) {
	upgrader := websocket.Upgrader{}
	var write sync.Mutex
	bodyStarted := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, e := upgrader.Upgrade(w, r, nil)
		if e != nil {
			return
		}
		defer ws.Close()
		send := func(v any) { write.Lock(); defer write.Unlock(); ws.WriteJSON(v) }
		for {
			var req struct {
				ID     int    `json:"id"`
				Method string `json:"method"`
			}
			if ws.ReadJSON(&req) != nil {
				return
			}
			switch req.Method {
			case "Network.enable":
				send(map[string]any{"id": req.ID, "result": map[string]any{}})
				send(map[string]any{"method": "Network.requestWillBeSent", "params": map[string]any{"requestId": "r1", "timestamp": 10.0, "wallTime": 1000.0, "type": "Fetch", "request": map[string]any{"url": "http://fixture/api?q=blue", "method": "GET"}}})
				send(map[string]any{"method": "Network.loadingFinished", "params": map[string]any{"requestId": "r1", "timestamp": 10.1}})
			case "Network.getResponseBody":
				close(bodyStarted)
				id := req.ID
				go func() {
					time.Sleep(50 * time.Millisecond)
					send(map[string]any{"id": id, "result": map[string]any{"body": `{"value":42,"nested":{"token":"secret"}}`, "base64Encoded": false}})
				}()
			default:
				send(map[string]any{"id": req.ID, "result": map[string]any{}})
			}
		}
	}))
	defer server.Close()
	store, _ := evidence.New(t.TempDir())
	c := &CDP{Modules: []string{"cdp-network"}, Endpoint: "ws" + strings.TrimPrefix(server.URL, "http"), Scope: Scope{RunID: "run", AccountID: "a", EnvironmentID: "env"}, Store: store}
	c.BeginAction("action1")
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if e := c.Start(ctx); e != nil {
		t.Fatal(e)
	}
	select {
	case <-bodyStarted:
	case <-ctx.Done():
		t.Fatal("body not requested")
	}
	coverage, e := c.Stop()
	if e != nil {
		t.Fatal(e)
	}
	if coverage.Events != 3 || coverage.Dropped != 0 || coverage.Modules["cdp-console"] != "disabled" {
		t.Fatalf("%+v", coverage)
	}
	rows := evidenceRows(t, store, "a", evidence.Query{Kind: "Network.body"})
	if len(rows) != 1 {
		t.Fatal("body lost during stop")
	}
	b, _ := json.Marshal(rows[0])
	if strings.Contains(string(b), "secret") {
		t.Fatal("body redaction failed")
	}
	if len(rows[0].Links) != 1 || rows[0].Links[0].Status != "inferred" {
		t.Fatal("association provenance lost")
	}
}
func TestObserverRejectsUnauthenticatedRemoteEndpoint(t *testing.T) {
	c := &CDP{Endpoint: "ws://192.0.2.1:9222/devtools/page/x"}
	if e := c.Start(context.Background()); e == nil {
		t.Fatal("remote debug endpoint admitted without tunnel")
	}
}
