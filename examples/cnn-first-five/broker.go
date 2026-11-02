//go:build ignore

// Agent-authored Toolify source. Requires an owner-bound cnn.search GET rule.
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"time"
)

type story struct {
	Headline string `json:"headline"`
	URL      string `json:"url"`
}

func run() error {
	query := map[string]string{"country": "US", "from": "0", "page": "1", "request_id": "toolify-cnn-search", "site": "cnn", "size": "10", "sort": "newest", "tenant": "cnn-all-access", "types": "article"}
	payload, err := json.Marshal(map[string]any{"operation": "cnn.search", "query": query})
	if err != nil {
		return err
	}
	req, err := http.NewRequest("POST", os.Getenv("WORKFLOW_BROKER_URL")+"/v1/request", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+os.Getenv("WORKFLOW_BROKER_TOKEN"))
	client := &http.Client{Timeout: 20 * time.Second}
	if socket := os.Getenv("WORKFLOW_BROKER_SOCKET"); socket != "" {
		client.Transport = &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		}}
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("broker returned HTTP %d", resp.StatusCode)
	}
	var reply struct {
		Status int    `json:"status"`
		Body   string `json:"body_base64"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&reply); err != nil {
		return err
	}
	if reply.Status != 200 {
		return fmt.Errorf("CNN returned HTTP %d", reply.Status)
	}
	body, err := base64.StdEncoding.DecodeString(reply.Body)
	if err != nil {
		return err
	}
	var value struct {
		Message string  `json:"message"`
		Result  []story `json:"result"`
	}
	if err := json.Unmarshal(body, &value); err != nil {
		return err
	}
	if value.Message != "success" || len(value.Result) < 5 {
		return errors.New("CNN search did not return five stories")
	}
	for _, s := range value.Result[:5] {
		u, err := url.Parse(s.URL)
		if err != nil || u.Scheme != "https" || u.Host != "www.cnn.com" || s.Headline == "" {
			return errors.New("invalid story")
		}
	}
	return json.NewEncoder(os.Stdout).Encode(value.Result[:5])
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
