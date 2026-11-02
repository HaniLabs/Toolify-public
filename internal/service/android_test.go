package service

import (
	"context"
	"encoding/json"
	"runtime"
	"strings"
	"testing"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

func TestAndroidEnvironmentAndAccountBoundary(t *testing.T) {
	s, err := New(t.TempDir(), "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	call := func(op string, a map[string]any) error { _, e := s.Call(ctx, "owner", op, a); return e }
	for _, env := range []map[string]any{
		{"id": "bad", "kind": "android-emulator", "android_package": "com.example;id"},
		{"id": "bad", "kind": "android-emulator", "android_package": "com.android.settings", "origins": []string{"http://localhost"}},
		{"id": "bad", "kind": "browser", "android_package": "com.android.settings", "origins": []string{"http://localhost"}},
	} {
		if call("environment.put", env) == nil {
			t.Fatal("invalid Android environment admitted")
		}
	}
	if e := call("environment.put", map[string]any{"id": "device", "kind": "android-emulator", "android_package": "com.android.settings"}); e != nil {
		t.Fatal(e)
	}
	if call("account.put", map[string]any{"id": "bad", "environment_id": "device", "expected_identity": "someone"}) == nil {
		t.Fatal("unimplemented auth admitted")
	}
	if e := call("account.put", map[string]any{"id": "a", "environment_id": "device"}); e != nil {
		t.Fatal(e)
	}
	if call("account.put", map[string]any{"id": "b", "environment_id": "device"}) == nil {
		t.Fatal("shared account AVD admitted")
	}
	if call("capture.start", map[string]any{"account_id": "a"}) == nil {
		t.Fatal("unconfigured Android runtime succeeded")
	}
	for _, op := range []string{"auth.handoff", "workflow.create", "schedule.create"} {
		if call(op, map[string]any{"account_id": "a"}) == nil {
			t.Fatal("unimplemented mode admitted", op)
		}
	}
}
func TestAndroidArtifactsRequireExplicitScope(t *testing.T) {
	s, err := New(t.TempDir(), "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, kind := range []string{"android.ui", "android.logcat", "android.battery", "android.stream.log"} {
		ev, e := s.Evidence.Append(evidence.Event{RunID: "run", AccountID: "a", EnvironmentID: "env", Kind: kind, Data: map[string]any{"bytes": 18}}, []byte("private-native-text"))
		if e != nil {
			t.Fatal(e)
		}
		result, e := s.artifact("a", map[string]any{"event_ref": "run/" + ev.ID})
		if e != nil {
			t.Fatal(e)
		}
		if result.(map[string]any)["text"] != "private-native-text" {
			t.Fatal("wrong protected content")
		}
		if _, e = s.artifact("b", map[string]any{"event_ref": "run/" + ev.ID}); e == nil {
			t.Fatal("cross-account raw artifact leaked")
		}
		for _, row := range evidenceRowsTest(t, s.Evidence, "a", evidence.Query{}) {
			encoded, _ := json.Marshal(row)
			if strings.Contains(string(encoded), "private-native-text") {
				t.Fatal("bad metadata")
			}
		}
	}
}

func TestAndroidRestartPreservesUnverifiedCleanupFence(t *testing.T) {
	root := t.TempDir()
	s, e := New(root, "missing-go", "missing-cua")
	if e != nil {
		t.Fatal(e)
	}
	s.state.Environments["env"] = Environment{ID: "env", Kind: "android-emulator", AndroidPackage: "com.android.settings"}
	s.state.Captures["run"] = CaptureRecord{RunID: "run", AccountID: "a", EnvironmentID: "env", State: "running"}
	if e = s.save(); e != nil {
		t.Fatal(e)
	}
	s.Close()
	s, e = New(root, "missing-go", "missing-cua")
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	r := s.state.Captures["run"]
	if r.State != "interrupted" || r.CleanupError == "" {
		t.Fatalf("restart claimed cleanup without proof: %+v", r)
	}
}

func TestAndroidCaptureCannotReplacePendingTeardown(t *testing.T) {
	if runtime.GOOS != "darwin" || runtime.GOARCH != "arm64" {
		t.Skip("local adapter platform")
	}
	s, err := New(t.TempDir(), "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.AndroidPython, s.AndroidBridge = "missing-python", "missing-bridge"
	env := Environment{ID: "device", Kind: "android-emulator", AndroidPackage: "com.android.settings"}
	for _, state := range []string{"starting", "running", "stopping"} {
		s.state.Captures["prior"] = CaptureRecord{RunID: "prior", AccountID: "a", EnvironmentID: env.ID, State: state}
		_, err := s.startAndroidCaptureFor(context.Background(), Account{ID: "a"}, env, "")
		if err == nil || !strings.Contains(err.Error(), "prior Android capture is active") {
			t.Fatalf("%s did not fence new boot: %v", state, err)
		}
		if len(s.state.Captures) != 1 || len(s.leases) != 0 {
			t.Fatal("rejected boot changed ownership")
		}
	}
}

func TestPerfettoEnvironmentBudget(t *testing.T) {
	for _, n := range []int{-1, 1, 9, 121} {
		if validateAndroidEnvironment(Environment{Kind: "android-emulator", AndroidPackage: "com.android.settings", AndroidPerfettoSeconds: n}) == nil {
			t.Fatal("bad budget accepted", n)
		}
	}
	for _, n := range []int{0, 10, 120} {
		if e := validateAndroidEnvironment(Environment{Kind: "android-emulator", AndroidPackage: "com.android.settings", AndroidPerfettoSeconds: n}); e != nil {
			t.Fatal(e)
		}
	}
	if validateAndroidEnvironment(Environment{Kind: "browser", AndroidPerfettoSeconds: 30}) == nil {
		t.Fatal("browser accepted Android collector")
	}
}

func TestAndroidPrivateHelperSelectionBoundary(t *testing.T) {
	base := Environment{Kind: "android-emulator", AndroidPackage: "org.example.app", AndroidLogcatStream: true, AndroidLogcatHelpers: []string{"worker"}}
	if err := validateAndroidEnvironment(base); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*Environment){
		func(e *Environment) { e.Kind = "android-usb" },
		func(e *Environment) { e.Kind = "browser" },
		func(e *Environment) { e.AndroidLogcatStream = false },
		func(e *Environment) { e.AndroidLogcatHelpers = []string{"worker", "worker"} },
		func(e *Environment) { e.AndroidLogcatHelpers = []string{"worker;id"} },
		func(e *Environment) { e.AndroidLogcatHelpers = []string{":worker"} },
		func(e *Environment) { e.AndroidLogcatHelpers = []string{"a", "b", "c", "d", "e", "f", "g", "h"} },
	} {
		candidate := base
		change(&candidate)
		if validateAndroidEnvironment(candidate) == nil {
			t.Fatal("invalid helper scope admitted", candidate)
		}
	}
}
