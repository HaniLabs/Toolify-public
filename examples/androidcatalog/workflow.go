// Agent-authored after real Cua Android discovery in outputs/android-go-first-discovery.json:
// query "tea" returned Green tea (8), Black tea (3), total_stock 11.
// Calls the declared interactive operation; no direct application API is assumed.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

type Input struct {
	Query string `json:"query"`
}
type Item struct {
	Name  string `json:"name"`
	Stock int    `json:"stock"`
}
type Output struct {
	Query string `json:"query"`
	Items []Item `json:"items"`
	Total int    `json:"total_stock"`
}

func run() error {
	var input Input
	decoder := json.NewDecoder(io.LimitReader(os.Stdin, 8193))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		return err
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF || len(input.Query) > 200 {
		return errors.New("one query up to 200 bytes required")
	}
	for _, r := range input.Query {
		if r < 32 || r > 126 {
			return errors.New("printable ASCII query required")
		}
	}
	raw, err := json.Marshal(map[string]any{"operation": "android.catalog.lookup", "arguments": input})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 110*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, os.Getenv("WORKFLOW_INTERACTIVE_URL")+"/v1/call", bytes.NewReader(raw))
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+os.Getenv("WORKFLOW_INTERACTIVE_TOKEN"))
	request.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 110 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("interactive redirects forbidden") }}
	response, err := client.Do(request)
	if err != nil {
		return errors.New("native UI lookup unavailable")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return errors.New("native UI lookup refused")
	}
	var envelope struct {
		Result Output `json:"result"`
	}
	decoder = json.NewDecoder(io.LimitReader(response.Body, 65537))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&envelope) != nil || decoder.Decode(&extra) != io.EOF {
		return errors.New("invalid native UI lookup response")
	}
	result := envelope.Result
	if result.Query != input.Query || result.Items == nil || len(result.Items) > 1000 {
		return errors.New("lookup response contract mismatch")
	}
	total := 0
	for _, item := range result.Items {
		if item.Name == "" || item.Stock < 0 || item.Stock > 1000000 {
			return errors.New("invalid catalog item")
		}
		total += item.Stock
	}
	if total != result.Total {
		return errors.New("catalog stock total mismatch")
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
