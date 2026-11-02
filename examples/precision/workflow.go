// Agent-authored controlled precision operation. The owner binds precision.lookup to the
// observed endpoint and credential policy; this program receives no cookies.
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
	var input struct {
		Query string `json:"query"`
	}
	if err := json.NewDecoder(os.Stdin).Decode(&input); err != nil {
		return err
	}
	payload, _ := json.Marshal(map[string]any{"operation": "precision.lookup", "query": map[string]string{"q": input.Query}})
	request, err := http.NewRequest("POST", os.Getenv("WORKFLOW_BROKER_URL")+"/v1/request", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+os.Getenv("WORKFLOW_BROKER_TOKEN"))
	client := &http.Client{Timeout: 4 * time.Second}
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
		Query  string      `json:"query"`
		Amount json.Number `json:"amount"`
	}
	if err = json.Unmarshal(body, &value); err != nil {
		return err
	}
	if value.Query != input.Query || value.Amount == "" {
		return fmt.Errorf("invalid precision reply")
	}
	// Preserve the provider's decimal token without binary floating point conversion.
	_, err = os.Stdout.Write(body)
	return err
}
