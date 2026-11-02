package cua

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestStructuredRefusalIsAnActionFailure(t *testing.T) {
	data, images, err := decodeCallMedia("browser_click", []byte(`{"isError":false,"structuredContent":{"effect":"refused","error":{"code":"browser_ref_stale"}}}`))
	if err == nil || !strings.Contains(err.Error(), "browser_ref_stale") || data["effect"] != "refused" || len(images) != 0 {
		t.Fatal("structured refusal became successful", data, err)
	}
	_, _, err = decodeCallMedia("get_browser_state", []byte(`{"isError":true,"content":[{"type":"text","text":"secret-value"}]}`))
	if err == nil || strings.Contains(err.Error(), "secret-value") {
		t.Fatal("raw error leaked")
	}
}

func TestCallMediaRejectsInvalidUnicodeBeforeDecoding(t *testing.T) {
	for _, raw := range [][]byte{
		[]byte(`{"structuredContent":{"value":"\ud800"}}`),
		[]byte(`{"structuredContent":{"value":"\udc00"}}`),
		append(append([]byte(`{"structuredContent":{"value":"`), 0xff), []byte(`"}}`)...),
	} {
		if _, _, err := decodeCallMedia("get_browser_state", raw); err == nil {
			t.Fatal("malformed structured Cua content accepted")
		}
	}
	for _, nested := range []string{`{"value":"\ud800"}`, `{"value":"\udc00"}`} {
		raw, err := json.Marshal(map[string]any{"content": []any{map[string]string{"type": "text", "text": nested}}})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err = decodeCallMedia("get_browser_state", raw); err == nil {
			t.Fatal("malformed nested Cua JSON accepted")
		}
	}
}

func TestCallMediaPreservesValidUnicodeAndPlainTextFallback(t *testing.T) {
	for _, tc := range []struct {
		raw, want string
	}{
		{`{"structuredContent":{"value":"\ud83d\ude00"}}`, "😀"},
		{`{"structuredContent":{"value":"�"}}`, "�"},
		{`{"structuredContent":{"value":"\\ud800"}}`, `\ud800`},
	} {
		data, _, err := decodeCallMedia("get_browser_state", []byte(tc.raw))
		if err != nil || data["value"] != tc.want {
			t.Fatalf("valid structured Unicode: %v %v", data, err)
		}
	}
	// Plain human text is not JSON and must not block a later valid object.
	raw, _ := json.Marshal(map[string]any{"content": []any{
		map[string]string{"type": "text", "text": `plain text mentioning "\ud800"`},
		map[string]string{"type": "text", "text": `{"value":"\ud83d\ude00"}`},
	}})
	data, _, err := decodeCallMedia("get_browser_state", raw)
	if err != nil || data["value"] != "😀" {
		t.Fatalf("plain text fallback or valid nested JSON failed: %v %v", data, err)
	}
	raw, _ = json.Marshal(map[string]any{"content": []any{
		map[string]string{"type": "text", "text": `{"value":"\\ud800"}`},
	}})
	data, _, err = decodeCallMedia("get_browser_state", raw)
	if err != nil || data["value"] != `\ud800` {
		t.Fatalf("nested literal escaped backslash changed: %v %v", data, err)
	}
}
