// Agent-authored authenticated variant after observing the fixture account flow.
// Input: {"query":"..."}; output matches the catalog's visible JSON outcome.
// This is one workflow example, not a trace compiler or the authoring engine.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"time"
)

type Input struct {
	Query string `json:"query"`
}
type Item struct {
	SKU   string `json:"sku"`
	Name  string `json:"name"`
	Stock int    `json:"stock"`
}
type Output struct {
	Query      string `json:"query"`
	Items      []Item `json:"items"`
	TotalStock int    `json:"total_stock"`
}

func run() error {
	var input Input
	dec := json.NewDecoder(io.LimitReader(os.Stdin, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&input); err != nil {
		return err
	}
	if len(input.Query) > 200 {
		return errors.New("query exceeds 200 bytes")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	// GET is read-only. No automatic retry is necessary for the controlled service.
	req, err := http.NewRequestWithContext(ctx, "GET", "http://127.0.0.1:7320/private/catalog?q="+url.QueryEscape(input.Query), nil)
	if err != nil {
		return err
	}
	var session struct {
		Cookie   string `json:"cookie"`
		Identity string `json:"identity"`
		Origin   string `json:"origin"`
	}
	if err = json.Unmarshal([]byte(os.Getenv("WORKFLOW_SESSION_JSON")), &session); err != nil {
		return errors.New("validated session required")
	}
	if session.Identity != "fixture-alice" || session.Origin != "http://127.0.0.1:7320" || session.Cookie == "" {
		return errors.New("session identity mismatch")
	}
	req.Header.Set("Cookie", session.Cookie)
	client := &http.Client{Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect refused") }}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("catalog returned %d", resp.StatusCode)
	}
	var result Output
	if err = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&result); err != nil {
		return err
	}
	if result.Query != input.Query {
		return errors.New("query identity mismatch")
	}
	sum := 0
	for _, p := range result.Items {
		if p.SKU == "" || p.Stock < 0 {
			return errors.New("invalid catalog item")
		}
		sum += p.Stock
	}
	if sum != result.TotalStock {
		return errors.New("catalog total mismatch")
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
