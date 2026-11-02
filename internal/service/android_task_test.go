package service

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/android"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/collector"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

var nativeExpected = json.RawMessage(`{"android_ui":{"package":"com.android.settings","nodes":[{"resource_id":"switch","checked":true}]}}`)
var nativeNode = `<node package="com.android.settings" resource-id="switch" checkable="true" checked="true" enabled="true" bounds="[10,20][80,90]"/>`

func TestAndroidOutcomeRejectsAmbiguousHiddenAndWrongState(t *testing.T) {
	expected, e := parseAndroidExpectation(nativeExpected, "com.android.settings")
	if e != nil {
		t.Fatal(e)
	}
	good := "<hierarchy>" + nativeNode + "</hierarchy>"
	if !matchAndroidUI([]byte(good), expected, 1080, 1920) {
		t.Fatal("valid UI rejected")
	}
	for _, bad := range []string{
		"<hierarchy>" + nativeNode + nativeNode + "</hierarchy>",
		strings.ReplaceAll(good, `checked="true"`, `checked="false"`),
		strings.ReplaceAll(good, `checkable="true"`, `checkable="false"`),
		strings.ReplaceAll(good, `[10,20][80,90]`, `[10,2000][80,2090]`),
		strings.ReplaceAll(good, `com.android.settings`, `other.app`),
		strings.ReplaceAll(good, `enabled="true"`, `enabled="true" password="true"`),
		good + good,
	} {
		if matchAndroidUI([]byte(bad), expected, 1080, 1920) {
			t.Fatal("invalid outcome passed", bad)
		}
	}
	for _, bad := range []string{`{"android_ui":{"package":"other.app","nodes":[{"text":"ok"}]}}`, `{"android_ui":{"package":"com.android.settings","nodes":[]}}`, `{"android_ui":{"package":"com.android.settings","nodes":[{"checked":true}]}}`, `{"android_ui":{"package":"com.android.settings","nodes":[{"xpath":"//*"}]}}`} {
		if _, e = parseAndroidExpectation([]byte(bad), "com.android.settings"); e == nil {
			t.Fatal("invalid contract admitted", bad)
		}
	}
}
func TestAndroidTaskOutcomeUsesProtectedArtifactAndCurrentBoot(t *testing.T) {
	s, e := New(t.TempDir(), "go", "cua")
	if e != nil {
		t.Fatal(e)
	}
	defer func() { s.captures = map[string]*Capture{}; s.Close() }()
	s.state.Environments["env"] = Environment{ID: "env", Kind: "android-emulator", AndroidPackage: "com.android.settings"}
	task := Task{ID: "task", AccountID: "a", RunID: "run", State: "running", Expected: nativeExpected}
	s.state.Tasks[task.ID] = task
	c := &Capture{Android: &android.Client{Binding: map[string]any{"boot_id": "boot"}}, Scope: collector.Scope{RunID: "run", AccountID: "a", EnvironmentID: "env"}, TaskID: task.ID}
	s.captures["run"] = c
	link := []evidence.Link{{ActionID: "action", Status: "observed", Basis: "test"}}
	ui, e := s.Evidence.Append(evidence.Event{AccountID: "a", RunID: "run", EnvironmentID: "env", SessionID: "boot", Kind: "android.ui", Links: link}, []byte("<hierarchy>"+nativeNode+"</hierarchy>"))
	if e != nil {
		t.Fatal(e)
	}
	end, e := s.Evidence.Append(evidence.Event{AccountID: "a", RunID: "run", EnvironmentID: "env", SessionID: "boot", Kind: "action.end", Links: link, Data: map[string]any{"tool": "android_snapshot", "succeeded": true, "artifacts": []string{"run/" + ui.ID}, "result": map[string]any{"interaction_available": true, "snapshot_id": "snapshot", "size": map[string]any{"width": 1080, "height": 1920}}}}, nil)
	if e != nil {
		t.Fatal(e)
	}
	ref := "run/" + end.ID
	c.LastSnapshot = ref
	c.Android.Binding["boot_id"] = "another-boot"
	if s.prepareTaskCompletion(task, ref) == nil {
		t.Fatal("foreign boot completed task")
	}
	c.Android.Binding["boot_id"] = "boot"
	c.LastSnapshot = "newer"
	if s.prepareTaskCompletion(task, ref) == nil {
		t.Fatal("stale snapshot completed task")
	}
	c.LastSnapshot = ref
	if e = s.prepareTaskCompletion(task, ref); e != nil {
		t.Fatal(e)
	}
	if s.state.Tasks[task.ID].State != "completing" {
		t.Fatal("completion not serialized")
	}
}
func TestPausedAndroidTaskAndAgentBudgetCannotBeBypassed(t *testing.T) {
	s, e := New(t.TempDir(), "go", "cua")
	if e != nil {
		t.Fatal(e)
	}
	defer func() { s.captures = map[string]*Capture{}; s.Close() }()
	s.state.Tasks["task"] = Task{ID: "task", State: "paused"}
	c := &Capture{Android: &android.Client{}, Scope: collector.Scope{RunID: "run", AccountID: "a", EnvironmentID: "env"}, TaskID: "task", ActionLimit: 1, Actions: 1}
	s.captures["run"] = c
	env := Environment{ID: "env", Kind: "android-emulator"}
	args := map[string]any{"run_id": "run", "tool": "android_launch", "arguments": map[string]any{}}
	if _, e = s.androidAction(context.Background(), "a", env, args); e == nil || !strings.Contains(e.Error(), "not running") {
		t.Fatal("paused capture bypass", e)
	}
	s.state.Tasks["task"] = Task{ID: "task", State: "running"}
	if _, e = s.androidAction(context.Background(), "a", env, args); e == nil || !strings.Contains(e.Error(), "budget") {
		t.Fatal("budget bypass", e)
	}
	if _, e = s.androidActionMode(context.Background(), "a", env, args, true); e == nil {
		t.Fatal("operator control without paused task")
	}
	if validateAccess(Account{Principals: []string{"agent"}, Grants: map[string][]string{"agent": {"task.operator_action"}}}) == nil {
		t.Fatal("operator permission delegated")
	}
}
