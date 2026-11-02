// Agent-authored after observing the Cua Fixture Form's Name and Notes text
// fields through the product on 2026-10-22 (outputs/linux-go-discovery.json).
// The immutable owner policy maps public keys to those exact accessible fields.
// This is an accessibility workflow; no application business API is inferred.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"
)

func main() {
	var input struct {
		Fields []string `json:"fields"`
	}
	decoder := json.NewDecoder(os.Stdin)
	decoder.DisallowUnknownFields()
	if decoder.Decode(&input) != nil || len(input.Fields) < 1 || len(input.Fields) > 16 {
		panic("1..16 field keys required")
	}
	payload, err := json.Marshal(map[string]any{"operation": "desktop.read", "arguments": map[string]any{"fields": input.Fields}})
	if err != nil {
		panic(err)
	}
	req, err := http.NewRequest("POST", os.Getenv("WORKFLOW_INTERACTIVE_URL")+"/v1/call", bytes.NewReader(payload))
	if err != nil {
		panic(err)
	}
	req.Header.Set("Authorization", "Bearer "+os.Getenv("WORKFLOW_INTERACTIVE_TOKEN"))
	transport := &http.Transport{}
	if socket := os.Getenv("WORKFLOW_BROKER_SOCKET"); socket != "" {
		transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		}
	}
	res, err := (&http.Client{Timeout: 35 * time.Second, Transport: transport}).Do(req)
	if err != nil {
		panic(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		panic("desktop field read refused")
	}
	var reply struct {
		Result map[string]string `json:"result"`
	}
	if json.NewDecoder(io.LimitReader(res.Body, 128<<10)).Decode(&reply) != nil || len(reply.Result) != len(input.Fields) {
		panic("unexpected read result")
	}
	for _, key := range input.Fields {
		if _, found := reply.Result[key]; !found {
			panic("missing field")
		}
	}
	out, err := json.Marshal(reply.Result)
	if err != nil {
		panic(err)
	}
	fmt.Println(string(out))
}
