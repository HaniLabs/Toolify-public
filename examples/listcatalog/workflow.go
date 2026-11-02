// Agent-authored from real Cua semantic observations: a textbox named
// "Search products", a "Search" button, and separate visible Query,
// Matching products, Total stock, Product and Available labels. The page displays no JSON.
// The host policy maps page/control IDs; this source has no direct site URL.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

func call(operation string, args any, out any) {
	raw, _ := json.Marshal(map[string]any{"operation": operation, "arguments": args})
	req, err := http.NewRequest("POST", os.Getenv("WORKFLOW_INTERACTIVE_URL")+"/v1/call", bytes.NewReader(raw))
	if err != nil {
		panic(err)
	}
	req.Header.Set("Authorization", "Bearer "+os.Getenv("WORKFLOW_INTERACTIVE_TOKEN"))
	client := &http.Client{Timeout: 10 * time.Second}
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
		values := map[string]string{}
		names := []string{}
		stocks := []int{}
		for _, text := range snapshot.Content {
			if strings.HasPrefix(text, "Product: ") {
				names = append(names, strings.TrimPrefix(text, "Product: "))
			}
			if strings.HasPrefix(text, "Available: ") {
				n, err := strconv.Atoi(strings.TrimPrefix(text, "Available: "))
				if err != nil {
					panic("invalid visible stock")
				}
				stocks = append(stocks, n)
			}
			for _, prefix := range []string{"Query: ", "Matching products: ", "Total stock: "} {
				if strings.HasPrefix(text, prefix) {
					values[prefix] = strings.TrimPrefix(text, prefix)
				}
			}
		}
		if values["Query: "] == input.Query && len(values) == 3 {
			count, countErr := strconv.Atoi(values["Matching products: "])
			stock, stockErr := strconv.Atoi(values["Total stock: "])
			if countErr != nil || stockErr != nil {
				panic("invalid visible number")
			}
			output, _ := json.Marshal(map[string]any{"query": input.Query, "matches": count, "total_stock": stock, "names": names, "stocks": stocks})
			fmt.Println(string(output))
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	panic("matching visible outcome unavailable")
}
