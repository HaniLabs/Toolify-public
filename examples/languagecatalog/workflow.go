// Agent-authored from Cua observations of the language fixture. The owner sets
// language on the fixed HTTP operation; this workflow cannot choose headers.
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
		Query string `json:"query"`
	}
	if err := json.NewDecoder(io.LimitReader(os.Stdin, 4096)).Decode(&input); err != nil {
		return err
	}
	if len(input.Query) == 0 || len(input.Query) > 100 {
		return errors.New("query requires 1..100 bytes")
	}
	payload, _ := json.Marshal(map[string]any{"operation": "language.lookup", "query": map[string]string{"query": input.Query}})
	req, err := http.NewRequest("POST", os.Getenv("WORKFLOW_BROKER_URL")+"/v1/request", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+os.Getenv("WORKFLOW_BROKER_TOKEN"))
	resp, err := (&http.Client{Timeout: 4 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("broker refused: HTTP %d", resp.StatusCode)
	}
	var response struct {
		Status int    `json:"status"`
		Body   string `json:"body_base64"`
	}
	if err = json.NewDecoder(io.LimitReader(resp.Body, 16384)).Decode(&response); err != nil {
		return err
	}
	if response.Status != 200 {
		return fmt.Errorf("language endpoint HTTP %d", response.Status)
	}
	raw, err := base64.StdEncoding.DecodeString(response.Body)
	if err != nil {
		return err
	}
	var value struct {
		Query    string `json:"query"`
		Greeting string `json:"greeting"`
		Language string `json:"accept_language"`
	}
	if err = json.Unmarshal(raw, &value); err != nil {
		return err
	}
	if value.Query != input.Query || value.Greeting == "" || value.Language == "" {
		return errors.New("missing localized result or mismatched query")
	}
	return json.NewEncoder(os.Stdout).Encode(value)
}
