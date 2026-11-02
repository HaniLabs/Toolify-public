package service

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestAndroidInputBoundsAndPublicRedaction(t *testing.T) {
	secret := "private O'Reilly $(echo not-a-command) %s"
	args := map[string]any{"snapshot_id": "observed", "ref": "n1", "text": secret}
	public, err := validateAndroidArguments("android_type", args)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(public)
	if strings.Contains(string(b), secret) || public["text"] != "[protected]" || args["text"] != secret {
		t.Fatal("input protection mutated private arguments or leaked text")
	}
	for _, value := range []any{"", "line\n", "é", strings.Repeat("x", 1025), strings.Repeat("%s", 16), 42} {
		args["text"] = value
		if _, err = validateAndroidArguments("android_type", args); err == nil {
			t.Fatal("unsupported text accepted")
		}
	}
	for tool, args := range map[string]map[string]any{
		"android_key":      {"snapshot_id": "s", "ref": "n1", "key": "home"},
		"android_scroll":   {"snapshot_id": "s", "ref": "n1", "direction": "left"},
		"android_tap":      {"snapshot_id": "s", "ref": "n1", "command": "injected"},
		"android_snapshot": {"extra": "ignored"},
	} {
		if _, err = validateAndroidArguments(tool, args); err == nil {
			t.Fatal("invalid arguments accepted", tool)
		}
	}
}
