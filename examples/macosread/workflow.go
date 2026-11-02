// Agent-authored from the actual TextEdit Cua observation on 2026-10-23.
// The owner policy binds body to the unique AXTextArea and title to AXWindow.
// Select only declared field keys; the product independently attests each read.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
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
	res, err := (&http.Client{Timeout: 35 * time.Second}).Do(req)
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
