package service

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/collector"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/cua"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

var macExpected = json.RawMessage(`{"desktop_ui":{"window_title":"Catalog","nodes":[{"name":"Result","role":"AXStaticText","value":"done"}]}}`)

func macTree() cua.NativeSnapshot {
	var tree cua.NativeSnapshot
	json.Unmarshal([]byte(`{"snapshot_id":"s12345678","pid":42,"window_id":7,"window_title":"Catalog","screenshot_frame_valid":true,"window_bounds":{"X":10,"Y":20,"Width":200,"Height":200},"elements":[{"element_token":"s12345678:1","element_index":1,"role":"AXStaticText","label":"Result","value":"done","frame":{"x":11,"y":21,"w":80,"h":40}}]}`), &tree)
	return tree
}

func TestMacTaskExactPredicatesAndWindowBounds(t *testing.T) {
	expected, err := parseDesktopExpectation(macExpected, "Catalog")
	if err != nil {
		t.Fatal(err)
	}
	binding := cua.NativeBinding{PID: 42, WindowID: 7, WindowTitle: "Catalog"}
	good := macTree()
	check := func(tree cua.NativeSnapshot) bool {
		raw, _ := json.Marshal(tree)
		return matchMacUI(raw, expected, good.ID, binding)
	}
	if !check(good) {
		t.Fatal("matching protected tree rejected")
	}
	for _, mutate := range []func(*cua.NativeSnapshot){
		func(v *cua.NativeSnapshot) { v.Nodes[0].Value = "wrong" },
		func(v *cua.NativeSnapshot) { v.Nodes[0].Value = 42 },
		func(v *cua.NativeSnapshot) { v.Nodes[0].Frame.X = 1 },
		func(v *cua.NativeSnapshot) { v.Nodes[0].Frame.W = 0 },
		func(v *cua.NativeSnapshot) { v.Nodes[0].Role = "AXTextField" },
		func(v *cua.NativeSnapshot) { v.Truncated = true },
		func(v *cua.NativeSnapshot) { v.ScreenshotValid = false },
		func(v *cua.NativeSnapshot) { v.PID = 43 },
		func(v *cua.NativeSnapshot) { v.WindowID = 8 },
		func(v *cua.NativeSnapshot) { v.WindowTitle = "Foreign" },
		func(v *cua.NativeSnapshot) { v.ID = "old" },
		func(v *cua.NativeSnapshot) {
			n := v.Nodes[0]
			n.Token = "s12345678:2"
			n.Value = "wrong"
			v.Nodes = append(v.Nodes, n)
		},
		func(v *cua.NativeSnapshot) { v.Nodes = append(v.Nodes, v.Nodes[0]) },
	} {
		bad := macTree()
		mutate(&bad)
		if check(bad) {
			t.Fatal("invalid or ambiguous observation admitted", bad)
		}
	}
}

func TestMacTaskCompletionRequiresProtectedCurrentBoundEvidence(t *testing.T) {
	s, err := New(t.TempDir(), "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { s.captures = map[string]*Capture{}; s.Close() }()
	task := Task{ID: "task", AccountID: "a", RunID: "run", State: "running", Expected: macExpected}
	s.state.Tasks[task.ID] = task
	c := &Capture{ctx: context.Background(), MacOS: &cua.Native{Binding: cua.NativeBinding{PID: 42, WindowID: 7, WindowTitle: "Catalog"}, Ownership: cua.NativeOwnership{Session: "session"}}, Scope: collector.Scope{RunID: "run", AccountID: "a", EnvironmentID: "env"}, TaskID: task.ID, LastSnapshot: "s12345678"}
	s.captures["run"] = c
	links := []evidence.Link{{ActionID: "action", Status: "observed"}}
	raw, _ := json.Marshal(macTree())
	ui, err := s.Evidence.Append(evidence.Event{AccountID: "a", RunID: "run", EnvironmentID: "env", TargetID: "7", TargetType: "macos-window", SessionID: "session", ProcessID: 42, Kind: "desktop.ui", Links: links}, raw)
	if err != nil {
		t.Fatal(err)
	}
	end, err := s.Evidence.Append(evidence.Event{AccountID: "a", RunID: "run", EnvironmentID: "env", TargetID: "7", TargetType: "macos-window", SessionID: "session", ProcessID: 42, Kind: "action.end", Links: links, Data: map[string]any{"tool": "desktop_snapshot", "succeeded": true, "snapshot_id": c.LastSnapshot, "artifacts": []string{"run/" + ui.ID}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !s.macOutcome(task, c, end) {
		t.Fatal("valid protected observation rejected")
	}
	for _, mutate := range []func(*evidence.Event){func(e *evidence.Event) { e.AccountID = "other" }, func(e *evidence.Event) { e.EnvironmentID = "other" }, func(e *evidence.Event) { e.TargetID = "8" }, func(e *evidence.Event) { e.ProcessID = 43 }, func(e *evidence.Event) { e.SessionID = "other" }, func(e *evidence.Event) { e.TargetType = "linux-space" }, func(e *evidence.Event) { e.Received = time.Now().Add(-31 * time.Second) }, func(e *evidence.Event) { e.Links = []evidence.Link{{ActionID: "other"}} }} {
		bad := end
		mutate(&bad)
		if s.macOutcome(task, c, bad) {
			t.Fatal("unbound or expired evidence accepted")
		}
	}
	c.LastSnapshot = "new"
	if s.macOutcome(task, c, end) {
		t.Fatal("stale snapshot accepted")
	}
	c.LastSnapshot = "s12345678"
	if err = s.prepareTaskCompletion(task, "run/"+end.ID); err != nil {
		t.Fatal(err)
	}
	if s.state.Tasks[task.ID].State != "completing" {
		t.Fatal("completion not serialized")
	}
	s.state.Tasks[task.ID] = task
	if _, err = s.Evidence.Append(evidence.Event{AccountID: "a", RunID: "run", EnvironmentID: "env", Kind: "action.start"}, nil); err != nil {
		t.Fatal(err)
	}
	if err = s.prepareTaskCompletion(task, "run/"+end.ID); err == nil {
		t.Fatal("intervening action ignored")
	}
}

func TestMacTaskPauseAndSeparateBudgets(t *testing.T) {
	s, err := New(t.TempDir(), "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { s.captures = map[string]*Capture{}; s.Close() }()
	c := &Capture{ctx: context.Background(), MacOS: &cua.Native{}, Scope: collector.Scope{RunID: "run", AccountID: "a", EnvironmentID: "env"}, TaskID: "task", Actions: 1, ActionLimit: 1}
	s.captures["run"] = c
	s.state.Tasks["task"] = Task{ID: "task", State: "paused"}
	args := map[string]any{"run_id": "run", "task_id": "task", "tool": "desktop_act", "arguments": map[string]any{}}
	if _, err = s.macAction(context.Background(), "a", Environment{ID: "env"}, args); err == nil || !strings.Contains(err.Error(), "not running") {
		t.Fatal("pause bypassed", err)
	}
	args["tool"] = "desktop_snapshot"
	if _, err = s.macAction(context.Background(), "a", Environment{ID: "env"}, args); err == nil || !strings.Contains(err.Error(), "budget") {
		t.Fatal("budget bypassed", err)
	}
	c.OperatorActions = 100
	if _, err = s.macActionMode(context.Background(), "a", Environment{ID: "env"}, args, true); err == nil || !strings.Contains(err.Error(), "operator action budget") {
		t.Fatal("operator budget bypassed", err)
	}
	args["task_id"] = "foreign"
	if _, err = s.macActionMode(context.Background(), "a", Environment{ID: "env"}, args, true); err == nil || !strings.Contains(err.Error(), "this paused") {
		t.Fatal("operator task escaped", err)
	}
	c.TaskID = ""
	if _, err = s.macActionMode(context.Background(), "a", Environment{ID: "env"}, args, true); err == nil || !strings.Contains(err.Error(), "requires a task") {
		t.Fatal("operator escaped task", err)
	}
}
