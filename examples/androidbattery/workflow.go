// Agent-authored after inspecting the protected Android battery diagnostic and
// Cua Settings UI: level=100, scale=100, status=2, displayed "100 %" / "Charged".
// "full" means capacity is full; it does not infer charging from the status code.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"time"
)

func main() {
	var input struct {
		Field string `json:"field"`
	}
	if err := json.NewDecoder(os.Stdin).Decode(&input); err != nil {
		panic(err)
	}
	if input.Field != "percent" && input.Field != "full" {
		panic("field must be percent or full")
	}
	request, err := http.NewRequest("POST", os.Getenv("WORKFLOW_NATIVE_URL")+"/v1/call", bytes.NewBufferString(`{"operation":"android.battery.read","arguments":{}}`))
	if err != nil {
		panic(err)
	}
	request.Header.Set("Authorization", "Bearer "+os.Getenv("WORKFLOW_NATIVE_TOKEN"))
	client := &http.Client{Timeout: 10 * time.Second}
	response, err := client.Do(request)
	if err != nil {
		panic(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		panic("battery service unavailable")
	}
	var reply struct {
		Result struct {
			Level int `json:"level"`
			Scale int `json:"scale"`
		} `json:"result"`
	}
	if err = json.NewDecoder(response.Body).Decode(&reply); err != nil {
		panic(err)
	}
	if reply.Result.Scale <= 0 || reply.Result.Level < 0 || reply.Result.Level > reply.Result.Scale {
		panic("battery reading outside contract")
	}
	var value any
	if input.Field == "percent" {
		value = 100 * float64(reply.Result.Level) / float64(reply.Result.Scale)
	} else {
		value = reply.Result.Level == reply.Result.Scale
	}
	data, err := json.Marshal(map[string]any{"value": value})
	if err != nil {
		panic(err)
	}
	fmt.Println(string(data))
}
