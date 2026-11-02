package service

import (
	"context"
	"encoding/json"
	"testing"
)

func TestBrowserSettingsPersistAndRejectUnsupportedSurfaces(t *testing.T) {
	root := t.TempDir()
	s, err := New(root, "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	args := map[string]any{"id": "configured", "kind": "browser", "origins": []string{"http://127.0.0.1:7320"}, "browser_settings": map[string]any{"timezone": "Asia/Tokyo", "locale": "ja-JP", "languages": []string{"fr-FR", "fr"}, "viewport": map[string]any{"width": 840, "height": 600, "device_scale_factor": 2}}}
	if _, err = s.Call(context.Background(), "owner", "environment.put", args); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Call(context.Background(), "owner", "environment.put", args); err == nil {
		t.Fatal("mutable settings accepted")
	}
	before, _ := json.Marshal(s.state.Environments["configured"])
	for _, bad := range []map[string]any{
		{"id": "device", "kind": "android-emulator", "android_package": "com.android.settings", "browser_settings": map[string]any{"timezone": "Asia/Tokyo"}},
		{"id": "bad", "kind": "browser", "origins": []string{"http://127.0.0.1:7320"}, "browser_settings": map[string]any{"proxy": "http://localhost:8080"}},
	} {
		if _, err = s.Call(context.Background(), "owner", "environment.put", bad); err == nil {
			t.Fatal("unsupported settings admitted")
		}
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = New(root, "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	after, _ := json.Marshal(s.state.Environments["configured"])
	if string(before) != string(after) {
		t.Fatal("settings changed across service restart")
	}
}

func TestSettingsSessionLossDistinguishesNormalTeardown(t *testing.T) {
	s, err := New(t.TempDir(), "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, active := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		c := &Capture{ctx: ctx, cancel: cancel}
		done := make(chan struct{})
		close(done)
		if active {
			s.captures["run"] = c
		}
		if got := s.awaitBrowserCaptureEnd("run", c, done); got != active {
			t.Fatal("wrong teardown decision", got, active)
		}
		if (ctx.Err() != nil) != active {
			t.Fatal("normal close canceled Driver or lost session retained context")
		}
		if active && c.StopReason != "browser configuration session lost" {
			t.Fatal("missing interruption reason")
		}
		delete(s.captures, "run")
		cancel()
	}
}
