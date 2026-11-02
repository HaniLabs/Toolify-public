package service

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/collector"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/spaces"
)

var desktopExpected = json.RawMessage(`{"desktop_ui":{"window_title":"Form","nodes":[{"name":"Name","role":"text_field","value":"done"}]}}`)

func TestDesktopPredicatesRejectAmbiguityAndInvalidContracts(t *testing.T) {
	expected, err := parseDesktopExpectation(desktopExpected, "Form")
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte(`{"snapshot_id":"snap","nodes":[{"id":"n","name":"Name","role":"text_field","value":"done","bounds":[1,2,3,4]}]}`)
	if !matchDesktopUI(raw, expected, "snap") {
		t.Fatal("good node rejected")
	}
	for _, bad := range []string{strings.Replace(string(raw), `"done"`, `"wrong"`, 1), strings.Replace(string(raw), `[1,2,3,4]`, `[1,2,0,4]`, 1), strings.Replace(string(raw), `"snapshot_id":"snap"`, `"snapshot_id":"other"`, 1), strings.Replace(string(raw), `"nodes":`, `"truncated":true,"nodes":`, 1), strings.Replace(string(raw), `]}]}`, `]}]}`, 1) + `{}`} {
		if matchDesktopUI([]byte(bad), expected, "snap") {
			t.Fatal("bad tree accepted", bad)
		}
	}
	var tree spaces.Snapshot
	json.Unmarshal(raw, &tree)
	copy := tree.Nodes[0]
	copy.ID = "second"
	copy.Value = "other"
	tree.Nodes = append(tree.Nodes, copy)
	ambiguous, _ := json.Marshal(tree)
	if matchDesktopUI(ambiguous, expected, "snap") {
		t.Fatal("ambiguous name/role selector admitted")
	}
	for _, bad := range []string{`{"desktop_ui":{"window_title":"Other","nodes":[{"name":"Name","role":"text_field"}]}}`, `{"desktop_ui":{"window_title":"Form","nodes":[{"name":"Name"}]}}`, `{"desktop_ui":{"window_title":"Form","nodes":[{"name":"Name","role":"text_field","xpath":"x"}]}}`, `{"desktop_ui":{"window_title":"Form","nodes":[{"name":"Name","role":"text_field"},{"name":"Name","role":"text_field","value":"done"}]}}`} {
		if _, err = parseDesktopExpectation([]byte(bad), "Form"); err == nil {
			t.Fatal("bad expectation accepted", bad)
		}
	}
}
func TestDesktopOutcomeRequiresCurrentProtectedBoundEvidence(t *testing.T) {
	s, err := New(t.TempDir(), "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { s.captures = map[string]*Capture{}; s.Close() }()
	task := Task{ID: "task", AccountID: "a", RunID: "run", State: "running", Expected: desktopExpected}
	s.state.Tasks[task.ID] = task
	c := &Capture{ctx: context.Background(), Desktop: &spaces.Client{Binding: spaces.Binding{Space: "local:guest", WindowTitle: "Form", WindowID: "window", BootID: "boot", ProcessID: 42}}, Scope: collector.Scope{RunID: "run", AccountID: "a", EnvironmentID: "env"}, TaskID: task.ID, LastSnapshot: "snap"}
	s.captures["run"] = c
	link := []evidence.Link{{ActionID: "action", Status: "observed"}}
	ui, err := s.Evidence.Append(evidence.Event{AccountID: "a", RunID: "run", EnvironmentID: "env", TargetID: "window", SessionID: "boot", ProcessID: 42, Kind: "desktop.ui", Links: link}, []byte(`{"snapshot_id":"snap","nodes":[{"id":"n","name":"Name","role":"text_field","value":"done","bounds":[1,2,3,4]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	end, err := s.Evidence.Append(evidence.Event{AccountID: "a", RunID: "run", EnvironmentID: "env", TargetID: "window", SessionID: "boot", ProcessID: 42, Kind: "action.end", Links: link, Data: map[string]any{"tool": "desktop_snapshot", "succeeded": true, "snapshot_id": "snap", "artifacts": []string{"run/" + ui.ID}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !s.desktopOutcome(task, c, end) {
		t.Fatal("protected native outcome rejected")
	}
	for _, mutate := range []func(*evidence.Event){func(e *evidence.Event) { e.SessionID = "foreign" }, func(e *evidence.Event) { e.TargetID = "foreign" }, func(e *evidence.Event) { e.ProcessID = 43 }, func(e *evidence.Event) { e.Received = time.Now().Add(-31 * time.Second) }, func(e *evidence.Event) { e.Links = []evidence.Link{{ActionID: "different"}} }} {
		bad := end
		mutate(&bad)
		if s.desktopOutcome(task, c, bad) {
			t.Fatal("unbound/old evidence accepted")
		}
	}
	c.LastSnapshot = "new"
	if s.desktopOutcome(task, c, end) {
		t.Fatal("stale runtime snapshot accepted")
	}
	c.LastSnapshot = "snap"
	if err = s.prepareTaskCompletion(task, "run/"+end.ID); err != nil {
		t.Fatal(err)
	}
	if s.state.Tasks[task.ID].State != "completing" {
		t.Fatal("completion not serialized")
	}
}
func TestDesktopPausedAuthorityAndActionBudgets(t *testing.T) {
	s, err := New(t.TempDir(), "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { s.captures = map[string]*Capture{}; s.Close() }()
	c := &Capture{ctx: context.Background(), Desktop: &spaces.Client{}, Scope: collector.Scope{RunID: "run", AccountID: "a"}, TaskID: "task", Actions: 1, ActionLimit: 1}
	s.captures["run"] = c
	s.state.Tasks["task"] = Task{ID: "task", State: "paused"}
	args := map[string]any{"run_id": "run", "task_id": "task", "tool": "desktop_act"}
	if _, err = s.spaceAction(context.Background(), "a", Environment{}, args); err == nil || !strings.Contains(err.Error(), "not running") {
		t.Fatal("pause bypassed", err)
	}
	args["tool"] = "desktop_snapshot"
	if _, err = s.spaceAction(context.Background(), "a", Environment{}, args); err == nil || !strings.Contains(err.Error(), "budget") {
		t.Fatal("agent budget bypassed", err)
	}
	c.OperatorActions = 100
	if _, err = s.spaceActionMode(context.Background(), "a", Environment{}, args, true); err == nil || !strings.Contains(err.Error(), "operator action budget") {
		t.Fatal("operator budget bypassed", err)
	}
	c.TaskID = ""
	if _, err = s.spaceActionMode(context.Background(), "a", Environment{}, args, true); err == nil || !strings.Contains(err.Error(), "requires a task") {
		t.Fatal("operator escaped task scope", err)
	}
}

func TestTaskCancellationWaitsForAlreadyOwnedDrain(t *testing.T) {
	s, err := New(t.TempDir(), "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.state.Tasks["task"] = Task{ID: "task", AccountID: "a", RunID: "run", State: "running"}
	done := make(chan struct{})
	s.captureDone["run"] = done // stopCapture has already removed its active client
	returned := make(chan error, 1)
	go func() {
		_, err := s.task(context.Background(), Account{ID: "a"}, Environment{Kind: "linux-space"}, "task.cancel", map[string]any{"task_id": "task"})
		returned <- err
	}()
	select {
	case err := <-returned:
		t.Fatal("cancel returned before drain", err)
	case <-time.After(50 * time.Millisecond):
	}
	second := make(chan error, 1)
	go func() {
		_, err := s.task(context.Background(), Account{ID: "a"}, Environment{Kind: "linux-space"}, "task.cancel", map[string]any{"task_id": "task"})
		second <- err
	}()
	select {
	case err := <-second:
		t.Fatal("repeated cancel returned before drain", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(done)
	select {
	case err := <-second:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("repeated cancel stuck after drain")
	}
	select {
	case err := <-returned:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("cancel failed to finish after drain")
	}
	delete(s.captureDone, "run")
}
