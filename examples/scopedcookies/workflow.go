// Agent-authored controlled read-only workflow. Credentials stay in the broker.
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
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
	var input struct{ Query, Probe string }
	if err := json.NewDecoder(os.Stdin).Decode(&input); err != nil {
		return err
	}
	if os.Getenv("WORKFLOW_SESSION_JSON") != "" {
		return fmt.Errorf("session exposed")
	}
	client := &http.Client{Timeout: 2 * time.Second}
	if response, err := client.Get(input.Probe); err == nil {
		response.Body.Close()
		return fmt.Errorf("direct network authority exposed")
	}
	var output struct {
		Query   string `json:"query"`
		Stock   int    `json:"stock"`
		Outside bool   `json:"outside"`
	}
	for _, operation := range []string{"catalog.read", "outside.read"} {
		payload, _ := json.Marshal(map[string]any{"operation": operation, "query": map[string]string{"q": input.Query}})
		request, err := http.NewRequest("POST", os.Getenv("WORKFLOW_BROKER_URL")+"/v1/request", bytes.NewReader(payload))
		if err != nil {
			return err
		}
		request.Header.Set("Authorization", "Bearer "+os.Getenv("WORKFLOW_BROKER_TOKEN"))
		response, err := client.Do(request)
		if err != nil {
			return err
		}
		var envelope struct {
			Status int
			Body   string `json:"body_base64"`
		}
		err = json.NewDecoder(response.Body).Decode(&envelope)
		response.Body.Close()
		if err != nil {
			return err
		}
		if response.StatusCode != 200 || envelope.Status != 200 {
			return fmt.Errorf("operation refused")
		}
		body, err := base64.StdEncoding.DecodeString(envelope.Body)
		if err != nil {
			return err
		}
		if err = json.Unmarshal(body, &output); err != nil {
			return err
		}
	}
	if output.Query != input.Query || output.Stock < 1 || !output.Outside {
		return fmt.Errorf("invalid fixture result")
	}
	return json.NewEncoder(os.Stdout).Encode(output)
}
