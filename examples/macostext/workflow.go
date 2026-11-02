// Authored from the actual Cua field observation recorded in
// outputs/macos-text-discovery-checks.json: blue -> 2 products, 19 stock.
// The host projects Matched query, Matching products and Total stock;
// this compiled workflow uses the fixed interactive operation, not an app API.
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
type Output struct {
	Query string `json:"query"`
	Count int    `json:"item_count"`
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
	raw, err := json.Marshal(map[string]any{"operation": "macos.catalog.lookup", "arguments": input})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, os.Getenv("WORKFLOW_INTERACTIVE_URL")+"/v1/call", bytes.NewReader(raw))
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+os.Getenv("WORKFLOW_INTERACTIVE_TOKEN"))
	request.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 45 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("interactive redirects forbidden") }}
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
	if result.Query != input.Query || result.Count < 0 || result.Count > 1000 || result.Total < 0 || result.Total > 1000000 {
		return errors.New("native field result contract mismatch")
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
