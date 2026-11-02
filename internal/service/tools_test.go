package service

import (
	"encoding/json"
	"strings"
	"testing"
)

// MCP serializes the complete catalog, so a non-JSON value in any nested
// field breaks tools/list even when the corresponding API operation works.
func TestToolCatalogJSONSerialization(t *testing.T) {
	tools := Tools()
	if _, err := json.Marshal(map[string]any{"tools": tools}); err != nil {
		t.Fatal(err)
	}
	for _, tool := range tools {
		if tool.Name != "environment_put" {
			continue
		}
		props := tool.InputSchema["properties"].(map[string]any)
		proxy := props["android_http_proxy"].(map[string]any)
		address := proxy["properties"].(map[string]any)["address"].(map[string]any)
		if address["type"] != "string" {
			t.Fatal("proxy address must advertise a string")
		}
		return
	}
	t.Fatal("environment tool missing")
}

func TestCaptureActionAdvertisesCompositeRuntimeBoundary(t *testing.T) {
	for _, tool := range Tools() {
		if tool.Operation == "capture.action" {
			for _, phrase := range []string{"direct Cua on macOS", "do not support the Spaces browser runtime", "macOS Apple Silicon"} {
				if !strings.Contains(tool.Description, phrase) {
					t.Fatalf("capture.action description missing runtime boundary %q", phrase)
				}
			}
			return
		}
	}
	t.Fatal("capture.action tool missing")
}
