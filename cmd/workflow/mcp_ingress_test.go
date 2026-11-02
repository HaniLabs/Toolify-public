package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestMCPRejectsDuplicateInput(t *testing.T) {
	if os.Getenv("TOOLIFY_MCP_TEST_CHILD") == "1" {
		if err := mcp("http://127.0.0.1:1", "unused"); err != nil {
			os.Exit(2)
		}
		return
	}
	for _, input := range []string{
		`{"input":{"sku":"1","sku":"2"}}`,
		`{"input":"` + string([]byte{0xff}) + `"}`,
		`{"input":"\ud800"}`,
		`{"input":"\udc00"}`,
	} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestMCPRejectsDuplicateInput$")
		cmd.Env = append(os.Environ(), "TOOLIFY_MCP_TEST_CHILD=1")
		cmd.Stdin = strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"workflow_run","arguments":` + input + "}}\n")
		output, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		// The test runner writes its own PASS after the protocol line.
		line := bytes.SplitN(output, []byte("\n"), 2)[0]
		var response struct {
			Error struct {
				Code int `json:"code"`
			} `json:"error"`
		}
		if json.Unmarshal(line, &response) != nil || response.Error.Code != -32700 {
			t.Fatalf("invalid input was not refused as a parse error: %s", line)
		}
	}
}

func TestCallRejectsDuplicateOrTrailingInput(t *testing.T) {
	if os.Getenv("TOOLIFY_CALL_TEST_CHILD") == "1" {
		os.Args = []string{"workflow", "call", "--url", "http://127.0.0.1:1", "workflow.run"}
		if err := run(); err == nil || !strings.Contains(err.Error(), "invalid or over-limit JSON arguments") {
			os.Exit(2)
		}
		return
	}
	for _, input := range []string{`{"input":{"sku":"1","sku":"2"}}`, `{"input":{"sku":"1"}} {}`, `{"input":"` + string([]byte{0xff}) + `"}`, `{"input":"\ud800"}`, `{"input":"\udc00"}`} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestCallRejectsDuplicateOrTrailingInput$")
		cmd.Env = append(os.Environ(), "TOOLIFY_CALL_TEST_CHILD=1", "WORKFLOW_TOKEN=test")
		cmd.Stdin = strings.NewReader(input)
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("CLI failed to reject %s: %v %s", input, err, output)
		}
	}
}
