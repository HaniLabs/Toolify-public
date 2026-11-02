// Agent-authored from the Android/proxy select -> result observations. The analyzer
// supplies evidence candidates, not generated code or execution authority.
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
)

func call(operation string, query map[string]string) ([]byte, error) {
	body, _ := json.Marshal(map[string]any{"operation": operation, "query": query})
	req, err := http.NewRequest("POST", os.Getenv("WORKFLOW_BROKER_URL")+"/v1/request", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+os.Getenv("WORKFLOW_BROKER_TOKEN"))
	req.Header.Set("Content-Type", "application/json")
	response, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return nil, fmt.Errorf("broker refused operation %s", operation)
	}
	var result struct {
		Status int    `json:"status"`
		Body   string `json:"body_base64"`
	}
	if err = json.NewDecoder(io.LimitReader(response.Body, 128<<10)).Decode(&result); err != nil {
		return nil, err
	}
	if result.Status != 200 {
		return nil, fmt.Errorf("operation %s returned %d", operation, result.Status)
	}
	return base64.StdEncoding.DecodeString(result.Body)
}
func run() error {
	var input struct {
		Query string `json:"query"`
	}
	if err := json.NewDecoder(os.Stdin).Decode(&input); err != nil {
		return err
	}
	raw, err := call("catalog.select", map[string]string{"q": input.Query})
	if err != nil {
		return err
	}
	var selected struct {
		ID string `json:"selection_id"`
	}
	if err = json.Unmarshal(raw, &selected); err != nil {
		return err
	}
	if !strings.HasPrefix(selected.ID, "selection-") || len(selected.ID) != 34 {
		return fmt.Errorf("invalid selection identifier")
	}
	// Always obtain this identifier from the current response, never evidence or
	// a previous run. The application can expire it at any time.
	raw, err = call("catalog.result", map[string]string{"selection_id": selected.ID})
	if err != nil {
		return err
	}
	var result struct {
		Query string `json:"query"`
	}
	if err = json.Unmarshal(raw, &result); err != nil {
		return err
	}
	if result.Query != input.Query {
		return fmt.Errorf("result belongs to a different query")
	}
	_, err = os.Stdout.Write(raw)
	return err
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
