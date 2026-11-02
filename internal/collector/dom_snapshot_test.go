package collector

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/gorilla/websocket"
)

func TestDOMSnapshotRequiresAttestedPageAndUsesFixedReadOnlyCommand(t *testing.T) {
	if _, err := (&CDP{}).DOMSnapshot(context.Background()); err == nil {
		t.Fatal("unbound target accepted")
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		for {
			var request struct {
				ID     int             `json:"id"`
				Method string          `json:"method"`
				Params json.RawMessage `json:"params"`
			}
			if ws.ReadJSON(&request) != nil {
				return
			}
			result := any(map[string]any{})
			switch request.Method {
			case "Target.getTargetInfo":
				result = map[string]any{"targetInfo": map[string]any{"targetId": "page-1", "type": "page"}}
			case "DOMSnapshot.captureSnapshot":
				result = map[string]any{"documents": []any{}, "strings": []any{}}
			}
			if ws.WriteJSON(map[string]any{"id": request.ID, "result": result}) != nil {
				return
			}
		}
	}))
	defer server.Close()
	store, err := evidence.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	c := &CDP{Endpoint: "ws" + strings.TrimPrefix(server.URL, "http"), Scope: Scope{RunID: "r", AccountID: "a", EnvironmentID: "e"}, Store: store}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := c.Start(ctx); err != nil {
		t.Fatal(err)
	}
	raw, err := c.DOMSnapshot(ctx)
	if err != nil || !strings.Contains(string(raw), `"documents"`) {
		t.Fatalf("snapshot failed: %s %v", raw, err)
	}
	if _, err := c.Stop(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.DOMSnapshot(ctx); err == nil {
		t.Fatal("stopped observer accepted")
	}
}
