// Agent-authored catalog operation. The owner binds catalog.lookup to the
// observed endpoint and credential policy; this program receives no cookies.
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"time"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func run() error {
	var input struct {
		Query string `json:"query"`
	}
	if err := json.NewDecoder(os.Stdin).Decode(&input); err != nil {
		return err
	}
	payload, _ := json.Marshal(map[string]any{"operation": "catalog.lookup", "query": map[string]string{"q": input.Query}})
	request, err := http.NewRequest("POST", os.Getenv("WORKFLOW_BROKER_URL")+"/v1/request", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+os.Getenv("WORKFLOW_BROKER_TOKEN"))
	client := &http.Client{Timeout: 4 * time.Second}
	// Linux grants only this private Unix socket. macOS retains loopback TCP.
	if socket := os.Getenv("WORKFLOW_BROKER_SOCKET"); socket != "" {
		client.Transport = &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		}}
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return fmt.Errorf("broker refused request: HTTP %d", response.StatusCode)
	}
	var result struct {
		Status int    `json:"status"`
		Body   string `json:"body_base64"`
	}
	if err = json.NewDecoder(response.Body).Decode(&result); err != nil {
		return err
	}
	if result.Status == 401 {
		return fmt.Errorf("needs-sign-in: catalog session expired")
	}
	if result.Status != 200 {
		return fmt.Errorf("catalog HTTP %d", result.Status)
	}
	body, err := base64.StdEncoding.DecodeString(result.Body)
	if err != nil {
		return err
	}
	var value struct {
		Query string `json:"query"`
		Items []struct {
			SKU   string `json:"sku"`
			Name  string `json:"name"`
			Stock int    `json:"stock"`
		} `json:"items"`
		TotalStock int `json:"total_stock"`
	}
	if err = json.Unmarshal(body, &value); err != nil {
		return err
	}
	if value.Query != input.Query {
		return fmt.Errorf("catalog returned different query")
	}
	sum := 0
	for _, item := range value.Items {
		if item.SKU == "" || item.Stock < 0 {
			return fmt.Errorf("invalid catalog item")
		}
		sum += item.Stock
	}
	if sum != value.TotalStock {
		return fmt.Errorf("catalog total mismatch")
	}
	return json.NewEncoder(os.Stdout).Encode(value)
}
