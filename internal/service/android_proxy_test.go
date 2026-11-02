package service

import (
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/android"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

func TestProxyConfigurationChangesWorkflowAuthority(t *testing.T) {
	env := androidWorkflowEnv()
	env.Kind = "android-emulator"
	env.AndroidUSBSerial = ""
	env.AndroidSharedDevice = false
	spec := workflow.Spec{Mode: "interactive", Transport: "cua", ReadOnly: true, Operations: []string{env.AndroidWorkflowPolicy.Operation}, InteractivePolicySHA256: interactivePolicyHash(env)}
	env.AndroidHTTPProxy = &android.HTTPProxy{Kind: "http", Address: "10.0.2.2:8080"}
	if authorizeAndroidWorkflow(Account{}, env, "owner", spec) == nil {
		t.Fatal("unbound proxy policy admitted")
	}
	spec.InteractivePolicySHA256 = interactivePolicyHash(env)
	if e := authorizeAndroidWorkflow(Account{}, env, "owner", spec); e != nil {
		t.Fatal(e)
	}
	env.AndroidHTTPProxy = &android.HTTPProxy{Kind: "direct"}
	if authorizeAndroidWorkflow(Account{}, env, "owner", spec) == nil {
		t.Fatal("changed proxy policy admitted")
	}
	env.Kind = "android-usb"
	if validateAndroidEnvironment(env) == nil {
		t.Fatal("USB proxy setting admitted")
	}
}
func TestProxyProtectedOutcomeRequiresCaptureAndSnapshotRoute(t *testing.T) {
	good, bad := "http://10.0.2.2:8080", "direct"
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
			env.AndroidHTTPProxy = &android.HTTPProxy{Kind: "http", Address: "10.0.2.2:8080"}
			if test.environment == bad {
				env.AndroidHTTPProxy = &android.HTTPProxy{Kind: "direct"}
			}
			binding := androidWorkflowBinding{Serial: "emulator-5554", Boot: "boot", Package: env.AndroidPackage, Proxy: test.capture}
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
			binding.Proxy = test.snapshot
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
