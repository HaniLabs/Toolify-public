// Agent-authored read-only workflow for the controlled link catalog.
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
	body, _ := json.Marshal(map[string]any{"operation": "links.read"})
	req, err := http.NewRequest("POST", os.Getenv("WORKFLOW_BROKER_URL")+"/v1/request", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+os.Getenv("WORKFLOW_BROKER_TOKEN"))
	client := &http.Client{Timeout: 10 * time.Second}
	if socket := os.Getenv("WORKFLOW_BROKER_SOCKET"); socket != "" {
		client.Transport = &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		}}
	}
	response, err := client.Do(req)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return fmt.Errorf("broker HTTP %d", response.StatusCode)
	}
	var reply struct {
		Status int    `json:"status"`
		Body   string `json:"body_base64"`
	}
	if err := json.NewDecoder(response.Body).Decode(&reply); err != nil {
		return err
	}
	if reply.Status != 200 {
		return fmt.Errorf("upstream HTTP %d", reply.Status)
	}
	data, err := base64.StdEncoding.DecodeString(reply.Body)
	if err != nil {
		return err
	}
	var result struct {
		Results []story `json:"results"`
	}
	if err := json.Unmarshal(data, &result); err != nil {
		return err
	}
	if len(result.Results) < 5 {
		return errors.New("too few stories")
	}
	for _, s := range result.Results[:5] {
		u, err := url.Parse(s.URL)
		if err != nil || u.Scheme != "http" || u.Host != "127.0.0.1:7326" || s.Headline == "" {
			return errors.New("invalid story")
		}
	}
	return json.NewEncoder(os.Stdout).Encode(result.Results[:5])
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
