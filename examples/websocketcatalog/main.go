// Controlled read-only fixture: product results have no HTTP endpoint.
package main

import (
	_ "embed"
	"encoding/json"
	"flag"
	"github.com/gorilla/websocket"
	"log"
	"net/http"
	"strings"
	"time"
)

//go:embed index.html
var page []byte

//go:embed worker.js
var worker []byte

type item struct {
	SKU   string `json:"sku"`
	Name  string `json:"name"`
	Stock int    `json:"stock"`
}

var catalog = []item{{"B-101", "Blue notebook", 7}, {"P-201", "Blue pen", 19}, {"F-301", "Green folder", 12}}

func main() {
	addr := flag.String("addr", "127.0.0.1:7325", "loopback fixture address")
	flag.Parse()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Write(page)
		case "/worker.js":
			w.Header().Set("Content-Type", "text/javascript")
			w.Write(worker)
		default:
			http.NotFound(w, r)
		}
	})
	mux.HandleFunc("/live", func(w http.ResponseWriter, r *http.Request) {
		conn, err := (&websocket.Upgrader{}).Upgrade(w, r, http.Header{"X-Fixture-Secret": []string{"fixture-private-header"}})
		if err != nil {
			return
		}
		defer conn.Close()
		conn.SetReadLimit(1024)
		conn.WriteJSON(map[string]any{"kind": "ready", "password": "fixture-private-json"})
		conn.WriteMessage(websocket.TextMessage, []byte("fixture-private-text"))
		conn.WriteMessage(websocket.BinaryMessage, []byte("fixture-private-binary"))
		for {
			conn.SetReadDeadline(time.Now().Add(90 * time.Second))
			_, raw, err := conn.ReadMessage()
			if err != nil {
				return
			}
			var input struct {
				Query string `json:"query"`
			}
			if json.Unmarshal(raw, &input) != nil || len(input.Query) > 200 {
				return
			}
			items := []item{}
			stock := 0
			for _, it := range catalog {
				if strings.Contains(strings.ToLower(it.Name), strings.ToLower(input.Query)) {
					items = append(items, it)
					stock += it.Stock
				}
			}
			if err = conn.WriteJSON(map[string]any{"result": map[string]any{"query": input.Query, "items": items, "total_stock": stock}, "token": "fixture-private-response"}); err != nil {
				return
			}
		}
	})
	log.Printf("Read-only WebSocket fixture on %s", *addr)
	log.Fatal(http.ListenAndServe(*addr, mux))
}
