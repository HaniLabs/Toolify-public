//go:build ignore

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/broker"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

func TestForecastAdmissionAndSavedCodeSandbox(t *testing.T) {
	if runtime.GOOS != "darwin" && (runtime.GOOS != "linux" || os.Getenv("WORKFLOW_LINUX_SANDBOX_TEST") != "1") {
		t.Skip("saved-code sandbox test requires macOS or explicitly provisioned Linux sandbox")
	}
	goBin := os.Getenv("WORKFLOW_TEST_GO")
	if goBin == "" {
		goBin = "go"
	}
	goBin, err := exec.LookPath(goBin)
	if err != nil {
		t.Fatal("Go compiler required")
	}
	source, err := os.ReadFile("forecast.go")
	if err != nil {
		t.Fatal(err)
	}
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		day := time.Now().UTC()
		first, second := day.Format("2006-01-02"), day.AddDate(0, 0, 1).Format("2006-01-02")
		fixture := forecastFixture(first, second, "0")
		fixture["timezone"] = "UTC"
		_ = json.NewEncoder(w).Encode(fixture)
	}))
	defer provider.Close()
	manager := workflow.Manager{Root: t.TempDir(), Go: goBin}
	const exampleMarker = "//go:build ignore\n\n"
	if !strings.HasPrefix(string(source), exampleMarker) {
		t.Fatal("example-only build marker missing")
	}
	spec := workflow.Spec{
		Name: "forecast", AccountID: "fixture", Mode: "http", Transport: "broker", ReadOnly: true,
		Source: strings.TrimPrefix(string(source), exampleMarker), Evidence: []string{"discovery/event"}, AllowedOrigins: []string{provider.URL},
		Operations: []string{"weather.forecast"}, TimeoutSeconds: 20,
	}
	version, err := manager.Create(spec)
	if err != nil {
		t.Fatalf("source admission: %v", err)
	}
	if _, err = manager.Build(context.Background(), version.ID); err != nil {
		t.Fatalf("saved source build: %v", err)
	}
	query := map[string]broker.Parameter{}
	for _, key := range []string{"latitude", "longitude", "current", "daily", "timezone", "forecast_days", "temperature_unit"} {
		query[key] = broker.Parameter{Required: true, MaxBytes: 200}
	}
	rule := broker.Rule{ID: "weather.forecast", URL: provider.URL + "/forecast", Method: "GET", Network: "loopback", ReadOnly: true, MaxCalls: 1, MaxResponseBytes: 65536, Query: query}
	result, err := manager.RunAuthorized(context.Background(), version.ID, json.RawMessage(`{"latitude":"42.35843","longitude":"-71.05977"}`), true, "", []broker.Rule{rule})
	if err != nil {
		t.Fatalf("saved sandbox execution: %v", err)
	}
	var output map[string]any
	if json.Unmarshal(result.Output, &output) != nil || output["timezone"] != "UTC" {
		t.Fatal("saved sandbox returned unexpected forecast")
	}
}
