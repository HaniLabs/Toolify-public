// Agent-authored from the protected D-Bus Lookup call and visible catalog result.
// The saved process can request only the host-declared catalog.lookup operation.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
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
	raw, err := json.Marshal(map[string]any{"operation": "catalog.lookup", "arguments": input})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, os.Getenv("WORKFLOW_NATIVE_URL")+"/v1/call", bytes.NewReader(raw))
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+os.Getenv("WORKFLOW_NATIVE_TOKEN"))
	request.Header.Set("Content-Type", "application/json")
	transport := &http.Transport{}
	if socket := os.Getenv("WORKFLOW_BROKER_SOCKET"); socket != "" {
		transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		}
	}
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("native redirects forbidden") }}
	response, err := client.Do(request)
	if err != nil {
		return errors.New("native lookup unavailable")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return errors.New("native lookup refused")
	}
	var envelope struct {
		Result Output `json:"result"`
	}
	decoder = json.NewDecoder(io.LimitReader(response.Body, 65537))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&envelope) != nil || decoder.Decode(&extra) != io.EOF {
		return errors.New("invalid native lookup response")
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
