package service

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

func TestUSBEnvironmentAccountAndWorkflowBoundaries(t *testing.T) {
	s, _ := accountFixture(t)
	ctx := context.Background()
	base := map[string]any{"id": "usb", "kind": "android-usb", "android_package": "com.android.settings", "android_usb_serial": "phone-fixture", "android_shared_device_assurance": true, "native_operations": []string{batteryOperation}}
	for _, change := range []map[string]any{{"android_shared_device_assurance": false}, {"android_usb_serial": "emulator-5554"}, {"android_usb_serial": "host:5555"}, {"android_usb_serial": "phone\nother"}, {"android_logcat_stream": true}, {"android_perfetto_seconds": 10}, {"profile": "shared"}} {
		args := map[string]any{}
		for k, v := range base {
			args[k] = v
		}
		for k, v := range change {
			args[k] = v
		}
		if _, err := s.Call(ctx, "owner", "environment.put", args); err == nil {
			t.Fatal("invalid USB environment accepted", change)
		}
	}
	if _, err := s.Call(ctx, "owner", "environment.put", base); err != nil {
		t.Fatal(err)
	}
	base["id"] = "alias"
	base["android_package"] = "other.app"
	delete(base, "native_operations")
	if _, err := s.Call(ctx, "owner", "environment.put", base); err == nil {
		t.Fatal("same physical serial accepted for another environment")
	}
	if _, err := s.Call(ctx, "owner", "account.put", map[string]any{"id": "usb-account", "environment_id": "usb"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Call(ctx, "owner", "account.put", map[string]any{"id": "other-account", "environment_id": "usb"}); err == nil {
		t.Fatal("shared device accepted as isolated second account")
	}
	if _, err := s.Call(ctx, "owner", "capture.start", map[string]any{"account_id": "usb-account"}); err == nil {
		t.Fatal("unconfigured USB helper started")
	}
	env := s.state.Environments["usb"]
	a := s.state.Accounts["usb-account"]
	spec := workflow.Spec{Mode: "application-api", Transport: "native", ReadOnly: true, Operations: []string{batteryOperation}}
	if err := authorizeNative(a, env, "owner", spec); err != nil {
		t.Fatal(err)
	}
	if err := authorizeNative(a, env, "agent", spec); err == nil {
		t.Fatal("ungranted native operation accepted")
	}
	a.ExpectedIdentity = "someone"
	if err := authorizeNative(a, env, "owner", spec); err == nil {
		t.Fatal("USB authentication implied")
	}
}

func TestUSBCleanupRequiresOwnerAssuranceAndKeepsFence(t *testing.T) {
	s, _ := accountFixture(t)
	env := Environment{ID: "usb", Kind: "android-usb", AndroidUSBSerial: "phone", AndroidSharedDevice: true, AndroidPackage: "com.android.settings"}
	s.mu.Lock()
	s.state.Environments[env.ID] = env
	s.state.Accounts["phone"] = Account{ID: "phone", EnvironmentID: env.ID, State: "active"}
	s.state.Captures["run"] = CaptureRecord{RunID: "run", AccountID: "phone", EnvironmentID: env.ID, State: "interrupted", CleanupError: "unknown", Ended: time.Now()}
	s.mu.Unlock()
	_, err := s.Call(context.Background(), "owner", "capture.verify_cleanup", map[string]any{"account_id": "phone", "run_id": "run"})
	if err == nil || !strings.Contains(err.Error(), "device_ready_assurance") {
		t.Fatal(err)
	}
	if !s.state.Captures["run"].cleanupUnresolved() {
		t.Fatal("uncertainty erased")
	}
	if _, err := s.Call(context.Background(), "agent", "capture.verify_cleanup", map[string]any{"account_id": "phone", "run_id": "run", "device_ready_assurance": true}); err == nil {
		t.Fatal("agent supplied assurance")
	}
}
