// This fixture exercises projected browser observations against a bounded broker GET.
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
		City string `json:"city"`
	}
	d := json.NewDecoder(io.LimitReader(os.Stdin, 4097))
	d.DisallowUnknownFields()
	if d.Decode(&input) != nil || input.City == "" || len(input.City) > 32 {
		return errors.New("invalid city")
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return errors.New("trailing input")
	}
	payload, _ := json.Marshal(map[string]any{"operation": "fixture.lookup", "query": map[string]string{"name": input.City, "format": "json"}})
	req, err := http.NewRequest("POST", os.Getenv("WORKFLOW_BROKER_URL")+"/v1/request", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+os.Getenv("WORKFLOW_BROKER_TOKEN"))
	response, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	var envelope struct {
		Status int    `json:"status"`
		Body   string `json:"body_base64"`
	}
	if response.StatusCode != 200 || json.NewDecoder(io.LimitReader(response.Body, 32768)).Decode(&envelope) != nil || envelope.Status != 200 {
		return errors.New("broker request failed")
	}
	raw, err := base64.StdEncoding.DecodeString(envelope.Body)
	if err != nil || len(raw) > 16384 {
		return errors.New("invalid body")
	}
	var value struct {
		Name    string `json:"name"`
		Weather struct {
			Temperature json.Number `json:"temperature"`
		} `json:"weather"`
	}
	d = json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if d.Decode(&value) != nil || d.Decode(&extra) != io.EOF || value.Name != input.City || value.Weather.Temperature == "" {
		return errors.New("invalid provider response")
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"name": value.Name, "temperature": value.Weather.Temperature})
}
