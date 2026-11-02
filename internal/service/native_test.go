package service

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/android"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/collector"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

func TestNativeAuthorityAdmissionRevocationAndScheduleRecheck(t *testing.T) {
	s, e := New(t.TempDir(), "missing-go", "missing-cua")
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	ctx := context.Background()
	call := func(p, op string, args map[string]any) (any, error) { return s.Call(ctx, p, op, args) }
	for _, env := range []Environment{{ID: "bad", Kind: "browser", Origins: []string{"http://localhost"}, NativeOperations: []string{batteryOperation}}, {ID: "bad", Kind: "android-emulator", AndroidPackage: "other.app", NativeOperations: []string{batteryOperation}}, {ID: "bad", Kind: "android-emulator", AndroidPackage: "com.android.settings", NativeOperations: []string{"shell"}}} {
		var args map[string]any
		decode(env, &args)
		if _, e = call("owner", "environment.put", args); e == nil {
			t.Fatal("unsupported operation admitted")
		}
	}
	_, e = call("owner", "environment.put", map[string]any{"id": "device", "kind": "android-emulator", "android_package": "com.android.settings", "native_operations": []string{batteryOperation}})
	if e != nil {
		t.Fatal(e)
	}
	grants := map[string][]string{"agent": {"workflow.create", "workflow.run", "workflow.validate", "schedule.create"}}
	_, e = call("owner", "account.put", map[string]any{"id": "a", "environment_id": "device", "principals": []string{"agent"}, "grants": grants})
	if e != nil {
		t.Fatal(e)
	}
	event, e := s.Evidence.Append(evidence.Event{RunID: "discovery", AccountID: "a", EnvironmentID: "device", Kind: "action.end"}, nil)
	if e != nil {
		t.Fatal(e)
	}
	spec := workflow.Spec{Name: "battery", AccountID: "a", Mode: "application-api", Transport: "native", ReadOnly: true, Operations: []string{batteryOperation}, Evidence: []string{"discovery/" + event.ID}, Source: "package main;func main(){}", TimeoutSeconds: 5}
	var args map[string]any
	decode(spec, &args)
	if _, e = call("agent", "workflow.create", args); e == nil || !strings.Contains(e.Error(), "not granted") {
		t.Fatal("missing native grant admitted", e)
	}
	access := map[string]any{"account_id": "a", "principals": []string{"agent"}, "grants": grants, "native_operations": map[string][]string{"agent": {batteryOperation}}}
	if _, e = call("owner", "account.access", access); e != nil {
		t.Fatal(e)
	}
	created, e := call("agent", "workflow.create", args)
	if e != nil {
		t.Fatal(e)
	}
	v := created.(workflow.Version)
	if _, e = call("agent", "workflow.validate", map[string]any{"account_id": "a", "version_id": v.ID, "cases": []any{}}); e == nil || !strings.Contains(e.Error(), "evidence.artifact") {
		t.Fatal("native validation bypassed protected artifact grant", e)
	}
	if _, e = call("agent", "workflow.run", map[string]any{"account_id": "a", "version_id": v.ID, "input": map[string]any{}}); e == nil || !strings.Contains(e.Error(), "built and validated") {
		t.Fatal("unvalidated native job booted", e)
	}
	if len(s.state.Jobs) != 0 || len(s.state.Captures) != 0 {
		t.Fatal("unvalidated execution changed runtime state")
	}
	// A stale dispatch cannot upgrade missing native authority, even when it has
	// the API-level workflow.run grant and an unchanged revision.
	a := s.state.Accounts["a"]
	a.NativeOperations = nil
	s.state.Accounts["a"] = a
	s.state.Schedules["stale"] = Schedule{ID: "stale", AccountID: "a", Principal: "agent", AccountRevision: a.Revision, VersionID: v.ID, Enabled: true, Next: time.Now().Add(-time.Second), Input: json.RawMessage(`{}`)}
	s.Tick(ctx, time.Now())
	if !strings.Contains(s.state.Schedules["stale"].LastError, "not granted") || len(s.state.Jobs) != 0 {
		t.Fatal("schedule bypassed native grant")
	}
	if _, e = call("owner", "account.access", access); e != nil {
		t.Fatal(e)
	}
	if _, e = call("owner", "account.revoke", map[string]any{"account_id": "a", "principal": "agent"}); e != nil {
		t.Fatal(e)
	}
	if len(s.state.Accounts["a"].NativeOperations) != 0 {
		t.Fatal("revoke retained native authority")
	}
}

func TestNativeOutcomeRequiresCurrentUniqueProtectedUI(t *testing.T) {
	s, e := New(t.TempDir(), "go", "cua")
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	s.state.Environments["env"] = Environment{ID: "env", Kind: "android-emulator", AndroidPackage: "com.android.settings"}
	c := &Capture{Android: &android.Client{Binding: map[string]any{"boot_id": "boot"}}, Scope: collector.Scope{RunID: "run", AccountID: "a", EnvironmentID: "env"}}
	makeSnapshot := func(text string) string {
		links := []evidence.Link{{ActionID: evidence.ID(), Status: "observed"}}
		ui, e := s.Evidence.Append(evidence.Event{AccountID: "a", EnvironmentID: "env", RunID: "run", SessionID: "boot", Kind: "android.ui", Links: links}, []byte(`<hierarchy><node package="com.android.settings" text="Battery usage" bounds="[0,1][50,20]"/>`+text+`</hierarchy>`))
		if e != nil {
			t.Fatal(e)
		}
		end, e := s.Evidence.Append(evidence.Event{AccountID: "a", EnvironmentID: "env", RunID: "run", SessionID: "boot", Kind: "action.end", Links: links, Data: map[string]any{"tool": "android_snapshot", "succeeded": true, "artifacts": []string{"run/" + ui.ID}, "result": map[string]any{"snapshot_id": "opaque", "interaction_available": true, "size": map[string]any{"width": 1080, "height": 1920}}}}, nil)
		if e != nil {
			t.Fatal(e)
		}
		c.LastSnapshot = "run/" + end.ID
		return c.LastSnapshot
	}
	node := `<node package="com.android.settings" class="android.widget.TextView" text="73 %" bounds="[0,40][80,100]"/>`
	ref := makeSnapshot(node)
	for projection, expected := range map[string]string{"android.battery.percent": `{"value":73}`, "android.battery.full": `{"value":false}`} {
		if !s.matchBatteryOutcome("a", c, ref, projection, []byte(expected)) {
			t.Fatal("valid UI refused", projection)
		}
	}
	if s.matchBatteryOutcome("b", c, ref, "android.battery.percent", []byte(`{"value":73}`)) {
		t.Fatal("cross account UI")
	}
	c.Android.Binding["boot_id"] = "other"
	if s.matchBatteryOutcome("a", c, ref, "android.battery.percent", []byte(`{"value":73}`)) {
		t.Fatal("old boot UI")
	}
	c.Android.Binding["boot_id"] = "boot"
	for _, bad := range []string{node + node, node + strings.Replace(node, "73 %", "41 %", 1), strings.Replace(node, "com.android.settings", "other.app", 1), strings.Replace(node, "[0,40][80,100]", "[0,2000][80,2100]", 1)} {
		ref = makeSnapshot(bad)
		if s.matchBatteryOutcome("a", c, ref, "android.battery.percent", []byte(`{"value":73}`)) {
			t.Fatal("ambiguous/foreign/offscreen UI accepted")
		}
	}
	ref = makeSnapshot(node)
	c.LastSnapshot = "new"
	if s.matchBatteryOutcome("a", c, ref, "android.battery.percent", []byte(`{"value":73}`)) {
		t.Fatal("stale snapshot accepted")
	}
}
func TestNativeCaptureReservationRejectsInteractiveBypass(t *testing.T) {
	s, e := New(t.TempDir(), "go", "cua")
	if e != nil {
		t.Fatal(e)
	}
	defer func() { s.captures = map[string]*Capture{}; s.Close() }()
	s.captures["run"] = &Capture{WorkflowOwner: "native-owner", Android: &android.Client{}, Scope: collector.Scope{AccountID: "a", RunID: "run"}}
	_, e = s.androidAction(context.Background(), "a", Environment{}, map[string]any{"run_id": "run", "tool": "android_battery", "arguments": map[string]any{}, "owner": "native-owner"})
	if e == nil || !strings.Contains(e.Error(), "reserved") {
		t.Fatal("caller bypassed workflow reservation", e)
	}
}
