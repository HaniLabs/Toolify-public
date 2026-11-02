//go:build ignore

// Agent-authored Open-Meteo location lookup. Requires the fixed read-only
// weather.geocode broker rule; returns only the provider's top suggestion.
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

func run() error {
	var in struct {
		City string `json:"city"`
	}
	d := json.NewDecoder(io.LimitReader(os.Stdin, 8193))
	d.DisallowUnknownFields()
	if err := d.Decode(&in); err != nil {
		return err
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return errors.New("input must be one JSON object")
	}
	if strings.ToValidUTF8(in.City, "\uFFFD") != in.City || len(in.City) > 100 || len([]rune(in.City)) < 2 || in.City != strings.TrimSpace(in.City) {
		return errors.New("city must contain 2 or more characters and at most 100 bytes")
	}
	for _, r := range in.City {
		if r < 0x20 || r >= 0x7f && r <= 0x9f {
			return errors.New("city must not contain control characters")
		}
	}
	query := map[string]string{"name": in.City, "count": "1", "language": "en", "format": "json"}
	payload, err := json.Marshal(map[string]any{"operation": "weather.geocode", "query": query})
	if err != nil {
		return err
	}
	req, err := http.NewRequest("POST", os.Getenv("WORKFLOW_BROKER_URL")+"/v1/request", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+os.Getenv("WORKFLOW_BROKER_TOKEN"))
	req.Header.Set("Content-Type", "application/json")
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if socket := os.Getenv("WORKFLOW_BROKER_SOCKET"); socket != "" {
		transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		}
	}
	client := &http.Client{Transport: transport, Timeout: 15 * time.Second}
	response, err := client.Do(req)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("broker refused geocoding: HTTP %d", response.StatusCode)
	}
	var envelope struct {
		Status int    `json:"status"`
		Body   string `json:"body_base64"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 2<<20)).Decode(&envelope); err != nil {
		return err
	}
	if envelope.Status != http.StatusOK {
		return fmt.Errorf("geocoding returned HTTP %d", envelope.Status)
	}
	raw, err := base64.StdEncoding.DecodeString(envelope.Body)
	if err != nil {
		return err
	}
	var reply struct {
		Results []map[string]any `json:"results"`
	}
	j := json.NewDecoder(bytes.NewReader(raw))
	j.UseNumber()
	if err := j.Decode(&reply); err != nil {
		return err
	}
	if err := j.Decode(new(any)); err != io.EOF {
		return errors.New("geocoding response has trailing JSON")
	}
	if len(reply.Results) == 0 {
		return errors.New("no matching location found")
	}
	if len(reply.Results) != 1 {
		return errors.New("geocoding exceeded the requested result count")
	}
	for _, place := range reply.Results {
		if name, ok := place["name"].(string); !ok || name == "" {
			return errors.New("geocoding returned an invalid location")
		}
		if _, ok := place["latitude"].(json.Number); !ok {
			return errors.New("geocoding location lacks latitude")
		}
		if _, ok := place["longitude"].(json.Number); !ok {
			return errors.New("geocoding location lacks longitude")
		}
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"results": reply.Results})
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
