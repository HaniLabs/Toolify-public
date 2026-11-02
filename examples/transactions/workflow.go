// Agent-authored after observing the controlled fixture's Cua snapshot and POST.
// The coordinator supplies the reviewed fields, account, key and receipt check.
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func run() error {
	var fields map[string]string
	if err := json.NewDecoder(os.Stdin).Decode(&fields); err != nil {
		return err
	}
	body, _ := json.Marshal(map[string]any{"operation": "reservation.create", "body": fields})
	req, err := http.NewRequest("POST", os.Getenv("WORKFLOW_BROKER_URL")+"/v1/request", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+os.Getenv("WORKFLOW_BROKER_TOKEN"))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("broker submission unconfirmed; coordinator must reconcile")
	}
	var envelope struct {
		Status int    `json:"status"`
		Body   string `json:"body_base64"`
	}
	if err = json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&envelope); err != nil {
		return err
	}
	if envelope.Status != 200 {
		return fmt.Errorf("unexpected broker receipt status")
	}
	raw, err := base64.StdEncoding.DecodeString(envelope.Body)
	if err != nil {
		return err
	}
	var receipt struct {
		Identity string            `json:"identity"`
		Status   string            `json:"status"`
		Fields   map[string]string `json:"fields"`
	}
	if err = json.Unmarshal(raw, &receipt); err != nil {
		return err
	}
	if receipt.Identity != "fixture-alice" || receipt.Status != "committed" || receipt.Fields["sku"] != fields["sku"] || receipt.Fields["quantity"] != fields["quantity"] {
		return fmt.Errorf("receipt does not match expected outcome")
	}
	return json.NewEncoder(os.Stdout).Encode(receipt)
}
