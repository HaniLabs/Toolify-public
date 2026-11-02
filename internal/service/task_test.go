package service

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/collector"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/cua"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

func TestTaskRequiresOutcomeAndFailedStartIsDurable(t *testing.T) {
	s, _ := New(t.TempDir(), "missing-go", "missing-cua")
	defer func() { s.captures = map[string]*Capture{}; s.Close() }()
	a := Account{ID: "a"}
	env := Environment{ID: "env"}
	if _, e := s.task(context.Background(), a, env, "task.create", map[string]any{"description": "Find a product"}); e == nil {
		t.Fatal("unverifiable task admitted")
	}
	created, e := s.task(context.Background(), a, env, "task.create", map[string]any{"description": "Read catalog", "expected": map[string]any{"total_stock": 12}, "max_actions": 10})
	if e != nil {
		t.Fatal(e)
	}
	id := created.(Task).ID
	if _, e = s.task(context.Background(), a, env, "task.start", map[string]any{"task_id": id}); e == nil {
		t.Fatal("missing Cua passed")
	}
	if s.state.Tasks[id].State != "failed" || len(s.leases) != 0 {
		t.Fatal("failed task leaked state")
	}
	if _, e = s.task(context.Background(), Account{ID: "b"}, env, "task.get", map[string]any{"task_id": id}); e == nil {
		t.Fatal("cross-account task access")
	}
}
func TestTaskPausedAndBudgetCannotBeBypassedThroughCaptureActions(t *testing.T) {
	s, _ := New(t.TempDir(), "go", "cua")
	defer func() { s.captures = map[string]*Capture{}; s.Close() }()
	s.state.Tasks["task"] = Task{ID: "task", AccountID: "a", State: "paused"}
	s.captures["run"] = &Capture{TaskID: "task", Scope: collector.Scope{AccountID: "a"}, Actions: 2, ActionLimit: 2}
	args := map[string]any{"run_id": "run", "tool": "browser_click"}
	if _, e := s.action(context.Background(), "a", Environment{ID: "env"}, args); e == nil || e.Error() != "task is not running" {
		t.Fatal("paused task mutated", e)
	}
	task := s.state.Tasks["task"]
	task.State = "running"
	s.state.Tasks["task"] = task
	if _, e := s.action(context.Background(), "a", Environment{ID: "env"}, args); e == nil || e.Error() != "capture action budget exhausted" {
		t.Fatal("task budget bypass", e)
	}
}
func TestTaskRejectsStaleOrUnobservedOutcome(t *testing.T) {
	s, _ := New(t.TempDir(), "go", "cua")
	defer func() { s.captures = map[string]*Capture{}; s.Close() }()
	task := Task{ID: "task", AccountID: "a", State: "running", RunID: "run", Expected: json.RawMessage(`{"answer":0.10000000000000001}`)}
	s.state.Tasks[task.ID] = task
	s.state.Environments["env"] = Environment{ID: "env", Origins: []string{"http://127.0.0.1:7320"}}
	browser := &cua.Browser{}
	browser.TargetID = "target"
	capture := &Capture{Scope: collector.Scope{AccountID: "a", EnvironmentID: "env", RunID: "run"}, TaskID: "task", Browser: browser}
	s.captures["run"] = capture
	if e := s.prepareTaskCompletion(task, "run/missing"); e == nil {
		t.Fatal("invented outcome admitted")
	}
	appendOutcome := func(raw []byte) string {
		t.Helper()
		ev, e := s.Evidence.Append(evidence.Event{RunID: "run", AccountID: "a", EnvironmentID: "env", Kind: "action.end", Data: map[string]any{"tool": "get_browser_state", "succeeded": true, "result": map[string]any{"text": string(task.Expected)}}}, raw)
		if e != nil {
			t.Fatal(e)
		}
		ref := "run/" + ev.ID
		capture.LastSnapshot = ref
		return ref
	}
	if e := s.prepareTaskCompletion(task, appendOutcome(nil)); e == nil {
		t.Fatal("unprotected summary admitted")
	}
	raw := []byte(`{"target_id":"target","page":{"url":"http://127.0.0.1:7320/"},"content_refs":[{"name":"{\"answer\":0.1}","frame":"main","visibility":"in_viewport"}]}`)
	if e := s.prepareTaskCompletion(task, appendOutcome(raw)); e == nil {
		t.Fatal("rounded outcome admitted")
	}
	raw = []byte(`{"target_id":"target","page":{"url":"http://127.0.0.1:7320/"},"content_refs":[{"name":"{\"answer\":0.10000000000000001}","frame":"main","visibility":"in_viewport"}]}`)
	ref := appendOutcome(raw)
	if _, e := s.Evidence.Append(evidence.Event{RunID: "run", AccountID: "a", EnvironmentID: "env", Kind: "action.start"}, nil); e != nil {
		t.Fatal(e)
	}
	if e := s.prepareTaskCompletion(task, ref); e == nil {
		t.Fatal("stale outcome admitted")
	}
	if e := s.prepareTaskCompletion(task, appendOutcome(raw)); e != nil {
		t.Fatal(e)
	}
	if s.state.Tasks["task"].State != "completing" {
		t.Fatal("completion not reserved")
	}
}
