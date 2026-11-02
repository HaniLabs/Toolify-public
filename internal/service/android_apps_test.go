package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

func TestAPKEnvironmentAndWorkflowBinding(t *testing.T) {
	env := androidWorkflowEnv()
	env.Kind = "android-emulator"
	env.AndroidUSBSerial = ""
	env.AndroidSharedDevice = false
	old := interactivePolicyHash(env)
	env.AndroidAPKSHA256 = strings.Repeat("a", 64)
	if validateEnvironment(env) != nil || old == interactivePolicyHash(env) {
		t.Fatal("APK must bind admitted emulator workflow policy")
	}
	for _, kind := range []string{"android-usb", "browser", "macos-native", "linux-space"} {
		bad := env
		bad.Kind = kind
		if validateAndroidEnvironment(bad) == nil {
			t.Fatal("APK admitted outside owned emulator", kind)
		}
	}
	s, e := New(t.TempDir(), "missing-go", "missing-cua")
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	_, e = s.Call(context.Background(), "owner", "environment.put", map[string]any{"id": "pinned", "kind": "android-emulator", "android_package": "org.example.test", "android_apk_sha256": env.AndroidAPKSHA256})
	if e == nil {
		t.Fatal("missing imported APK admitted")
	}
}
func TestAPKImportAuthorityAndSourceSnapshot(t *testing.T) {
	s, e := New(t.TempDir(), "missing-go", "missing-cua")
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	s.AndroidPython = "missing-python"
	s.AndroidBridge = "/unused/bridge.py"
	file := filepath.Join(t.TempDir(), "input.apk")
	data := []byte("invalid APK data")
	if e = os.WriteFile(file, data, 0600); e != nil {
		t.Fatal(e)
	}
	hash := sha256.Sum256(data)
	digest := hex.EncodeToString(hash[:])
	args := map[string]any{"source_path": file, "sha256": digest, "package": "org.example.test"}
	if _, e = s.Call(context.Background(), "reader", "android.app.import", args); e == nil || !strings.Contains(e.Error(), "owner") {
		t.Fatal("nonowner import", e)
	}
	args["sha256"] = strings.Repeat("f", 64)
	if _, e = s.Call(context.Background(), "owner", "android.app.import", args); e == nil {
		t.Fatal("wrong bytes admitted")
	}
	args["sha256"] = digest
	if _, e = s.Call(context.Background(), "owner", "android.app.import", args); e == nil {
		t.Fatal("unverified signature admitted")
	}
	link := file + ".link"
	if e = os.Symlink(file, link); e != nil {
		t.Fatal(e)
	}
	args["source_path"] = link
	if _, e = s.Call(context.Background(), "owner", "android.app.import", args); e == nil {
		t.Fatal("source symlink admitted")
	}
	entries, _ := os.ReadDir(filepath.Join(s.root, "android-apps"))
	if len(entries) != 0 {
		t.Fatal("failed import left admitted data", entries)
	}
	if !ownerOperation("android.app.import") {
		t.Fatal("import must be owner-only in permission catalog")
	}
}

func TestAPKPinRejectsPreviouslyAuthorizedWorkflowPolicy(t *testing.T) {
	env := androidWorkflowEnv()
	env.Kind = "android-emulator"
	env.AndroidUSBSerial = ""
	env.AndroidSharedDevice = false
	spec := workflow.Spec{Mode: "interactive", Transport: "cua", ReadOnly: true, Operations: []string{env.AndroidWorkflowPolicy.Operation}, InteractivePolicySHA256: interactivePolicyHash(env)}
	env.AndroidAPKSHA256 = strings.Repeat("a", 64)
	if authorizeAndroidWorkflow(Account{}, env, "owner", spec) == nil {
		t.Fatal("unpinned workflow accepted in pinned environment")
	}
	spec.InteractivePolicySHA256 = interactivePolicyHash(env)
	if e := authorizeAndroidWorkflow(Account{}, env, "owner", spec); e != nil {
		t.Fatal(e)
	}
	env.AndroidAPKSHA256 = strings.Repeat("b", 64)
	if authorizeAndroidWorkflow(Account{}, env, "owner", spec) == nil {
		t.Fatal("workflow accepted after APK identity changed")
	}
}

func TestAPKProtectedOutcomeRequiresCaptureAndSnapshotPins(t *testing.T) {
	good, bad := strings.Repeat("a", 64), strings.Repeat("b", 64)
	for _, test := range []struct {
		name, capture, snapshot, environment string
		accepted                             bool
	}{
		{"matching", good, good, good, true}, {"capture_missing", "", good, good, false}, {"capture_changed", bad, good, good, false},
		{"snapshot_missing", good, "", good, false}, {"snapshot_changed", good, bad, good, false}, {"environment_changed", good, good, bad, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			s, e := New(t.TempDir(), "missing-go", "missing-cua")
			if e != nil {
				t.Fatal(e)
			}
			defer s.Close()
			env := androidWorkflowEnv()
			env.Kind = "android-emulator"
			env.AndroidUSBSerial = ""
			env.AndroidSharedDevice = false
			env.AndroidAPKSHA256 = test.environment
			binding := androidWorkflowBinding{Serial: "emulator-5554", Boot: "boot", Package: env.AndroidPackage, APK: test.capture}
			created := time.Now().Add(-time.Second)
			start, e := s.Evidence.Append(evidence.Event{AccountID: "a", RunID: "run", EnvironmentID: env.ID, Kind: "capture.start", Data: map[string]any{"binding": binding}}, nil)
			if e != nil {
				t.Fatal(e)
			}
			links := []evidence.Link{{ActionID: "action"}}
			ui, e := s.Evidence.Append(evidence.Event{AccountID: "a", RunID: "run", EnvironmentID: env.ID, TargetType: env.Kind, TargetID: binding.Serial, SessionID: binding.Boot, Kind: "android.ui", Links: links}, androidWorkflowXML())
			if e != nil {
				t.Fatal(e)
			}
			binding.APK = test.snapshot
			end, e := s.Evidence.Append(evidence.Event{AccountID: "a", RunID: "run", EnvironmentID: env.ID, TargetType: env.Kind, TargetID: binding.Serial, SessionID: binding.Boot, Kind: "action.end", Links: links, Data: map[string]any{"tool": "android_snapshot", "succeeded": true, "artifacts": []string{"run/" + ui.ID}, "result": map[string]any{"snapshot_id": "snapshot", "interaction_available": true, "size": map[string]int{"width": 1080, "height": 1920}, "scope": binding}}}, nil)
			if e != nil {
				t.Fatal(e)
			}
			s.state.Captures["run"] = CaptureRecord{RunID: "run", AccountID: "a", EnvironmentID: env.ID, State: "completed", Started: start.Received, Ended: time.Now()}
			_, _, e = s.storedAndroidWorkflowOutcome(Account{ID: "a"}, env, "run/"+end.ID, created)
			if (e == nil) != test.accepted {
				t.Fatalf("acceptance=%v want %v: %v", e == nil, test.accepted, e)
			}
		})
	}
}
