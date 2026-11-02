// Agent-authored from real Cua semantic observations: a textbox named
// "Search products", a "Search" button, and visible JSON result text.
// Cua prepares the session query. The final result comes from a fixed HTTP
// operation that refuses an unprepared query. Source receives no site URL or cookie.
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"
)

func call(operation string, args any, out any) {
	raw, _ := json.Marshal(map[string]any{"operation": operation, "arguments": args})
	req, err := http.NewRequest("POST", os.Getenv("WORKFLOW_HYBRID_URL")+"/v1/call", bytes.NewReader(raw))
	if err != nil {
		panic(err)
	}
	req.Header.Set("Authorization", "Bearer "+os.Getenv("WORKFLOW_HYBRID_TOKEN"))
	client := &http.Client{Timeout: 10 * time.Second}
	// Linux grants only the host-provided combined broker Unix socket.
	if socket := os.Getenv("WORKFLOW_BROKER_SOCKET"); socket != "" {
		client.Transport = &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		}}
	}
	res, err := client.Do(req)
	if err != nil {
		panic(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		panic("interactive operation refused")
	}
	var reply struct {
		Result json.RawMessage `json:"result"`
	}
	if json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&reply) != nil {
		panic("invalid operation result")
	}
	if out != nil {
		if json.Unmarshal(reply.Result, out) != nil {
			panic("invalid result shape")
		}
	}
}
func main() {
	var input struct {
		Query string `json:"query"`
	}
	if json.NewDecoder(os.Stdin).Decode(&input) != nil || len(input.Query) > 200 {
		panic("bounded query required")
	}
	call("browser.navigate", map[string]any{"page": "catalog"}, nil)
	call("browser.type", map[string]any{"control": "query", "text": input.Query}, nil)
	call("browser.click", map[string]any{"control": "search"}, nil)
	for i := 0; i < 12; i++ {
		var snapshot struct {
			Content []string `json:"content"`
		}
		call("browser.snapshot", map[string]any{}, &snapshot)
		for _, text := range snapshot.Content {
			var result struct {
				Query      string `json:"query"`
				Items      []any  `json:"items"`
				TotalStock *int   `json:"total_stock"`
			}
			if json.Unmarshal([]byte(text), &result) == nil && result.Query == input.Query && result.TotalStock != nil {
				var response struct {
					Status int    `json:"status"`
					Body   string `json:"body_base64"`
				}
				call("catalog.lookup", map[string]any{"query": map[string]string{"q": input.Query}}, &response)
				body, err := base64.StdEncoding.DecodeString(response.Body)
				if err != nil || response.Status != 200 || !json.Valid(body) {
					panic("prepared HTTP read unavailable")
				}
				fmt.Println(string(body))
				return
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	panic("matching visible outcome unavailable")
}
