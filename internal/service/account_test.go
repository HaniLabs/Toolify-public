package service

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

func accountFixture(t *testing.T) (*Service, string) {
	t.Helper()
	root := t.TempDir()
	s, err := New(root, "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"a", "b"} {
		_, err = s.Call(context.Background(), "owner", "environment.put", map[string]any{"id": "env-" + id, "kind": "browser", "origins": []string{"http://127.0.0.1:7320"}})
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.Call(context.Background(), "owner", "account.put", map[string]any{"id": id, "environment_id": "env-" + id, "principals": []string{"agent"}})
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { s.Close() })
	return s, root
}
func TestAccountRevocationFencesAndDrainsOldRequests(t *testing.T) {
	s, _ := accountFixture(t)
	ctx, done, _, _, err := s.admitAccount(context.Background(), "agent", "a", "evidence.search")
	if err != nil {
		t.Fatal(err)
	}
	finished := make(chan error, 1)
	go func() {
		_, err := s.Call(context.Background(), "owner", "account.revoke", map[string]any{"account_id": "a", "principal": "agent"})
		finished <- err
	}()
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("old request not canceled")
	}
	if _, err = s.Call(context.Background(), "agent", "evidence.search", map[string]any{"account_id": "a"}); err == nil {
		t.Fatal("revoked account admitted new request")
	}
	if _, err = s.Call(context.Background(), "agent", "evidence.search", map[string]any{"account_id": "b"}); err != nil {
		t.Fatal("unrelated account revoked", err)
	}
	select {
	case <-finished:
		t.Fatal("returned before old request settled")
	default:
	}
	// Model a late task/schedule publication from the already admitted request.
	s.mu.Lock()
	s.state.Tasks["late"] = Task{ID: "late", AccountID: "a", State: "queued"}
	s.state.Schedules["late"] = Schedule{ID: "late", AccountID: "a", Enabled: true}
	s.mu.Unlock()
	done()
	if err = <-finished; err != nil {
		t.Fatal(err)
	}
	view, err := s.accountView("owner", "a")
	if err != nil || view.Quiescing || view.Account.ChangePending {
		t.Fatal("cleanup incomplete", view, err)
	}
	if s.state.Tasks["late"].State != "canceled" || s.state.Schedules["late"].Enabled {
		t.Fatal("late publication survived authority cleanup")
	}
}
func TestExplicitEmptyGrantsAndAccountOwnerBoundary(t *testing.T) {
	s, _ := accountFixture(t)
	if _, err := s.Call(context.Background(), "agent", "account.revoke", map[string]any{"account_id": "a", "principal": "agent"}); err == nil {
		t.Fatal("agent changed owner policy")
	}
	_, err := s.Call(context.Background(), "owner", "account.access", map[string]any{"account_id": "a", "principals": []string{"agent"}, "grants": map[string][]string{"agent": {}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Call(context.Background(), "agent", "evidence.search", map[string]any{"account_id": "a"}); err == nil {
		t.Fatal("explicit deny fell back to read access")
	}
	if _, err = s.Call(context.Background(), "owner", "account.access", map[string]any{"account_id": "a", "principals": []string{"agent"}, "grants": map[string][]string{"agent": {"account.disconnect"}}}); err == nil {
		t.Fatal("owner operation delegated")
	}
}
func putTestHandoff(t *testing.T, s *Service, account string) evidence.Event {
	t.Helper()
	b, _ := json.Marshal(SessionMaterial{Cookie: "test=secret", Identity: account, Expires: time.Now().Add(time.Hour)})
	ev, err := s.Evidence.Append(evidence.Event{RunID: "run-" + account, AccountID: account, EnvironmentID: "env-" + account, Kind: "auth.handoff"}, b)
	if err != nil {
		t.Fatal(err)
	}
	s.state.Sessions[account] = SessionRef{RunID: ev.RunID, Artifact: ev.Artifact, Expires: time.Now().Add(time.Hour)}
	return ev
}
func TestDisconnectErasesHandoffsAndReconnectDoesNotReplay(t *testing.T) {
	s, root := accountFixture(t)
	ev := putTestHandoff(t, s, "a")
	other := putTestHandoff(t, s, "b")
	s.state.Schedules["sch"] = Schedule{ID: "sch", AccountID: "a", Enabled: true}
	_, err := s.Call(context.Background(), "owner", "account.disconnect", map[string]any{"account_id": "a"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Evidence.Raw("a", ev.RunID, ev.Artifact); err == nil {
		t.Fatal("handoff remains readable")
	}
	if _, err = s.Evidence.Raw("b", other.RunID, other.Artifact); err != nil {
		t.Fatal("other account handoff removed", err)
	}
	if _, err = s.Call(context.Background(), "owner", "capture.start", map[string]any{"account_id": "a"}); err == nil {
		t.Fatal("disconnected account started capture")
	}
	rows := evidenceRowsTest(t, s.Evidence, "a", evidence.Query{})
	if len(rows) != 1 || rows[0].Artifact != "" || rows[0].Data["protected_material_deleted"] != true {
		t.Fatal("redacted provenance not preserved", rows)
	}
	s.Close()
	s2, err := New(root, "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if s2.state.Accounts["a"].State != "disconnected" {
		t.Fatal("disconnect did not persist")
	}
	_, err = s2.Call(context.Background(), "owner", "account.reconnect", map[string]any{"account_id": "a"})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s2.state.Sessions["a"]; ok {
		t.Fatal("reconnect restored revoked handoff")
	}
	if s2.state.Schedules["sch"].Enabled {
		t.Fatal("reconnect replayed schedule")
	}
}
func TestPendingAccountCleanupSurvivesRestart(t *testing.T) {
	s, root := accountFixture(t)
	ev := putTestHandoff(t, s, "a")
	a := s.state.Accounts["a"]
	a.State = "disconnected"
	a.ChangePending = true
	a.SessionCleanup = true
	s.state.Accounts["a"] = a
	s.state.Schedules["pending"] = Schedule{ID: "pending", AccountID: "a", Enabled: true}
	s.state.Schedules["legacy"] = Schedule{ID: "legacy", AccountID: "b", Enabled: true}
	if err := s.save(); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s2, err := New(root, "go", "cua")
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if s2.state.Accounts["a"].ChangePending || s2.state.Schedules["pending"].Enabled {
		t.Fatal("pending intent not recovered")
	}
	if s2.state.Schedules["legacy"].Enabled {
		t.Fatal("unattributed legacy schedule retained owner authority")
	}
	if _, err = s2.Evidence.Raw("a", ev.RunID, ev.Artifact); err == nil {
		t.Fatal("restart retained revoked handoff")
	}
}
func TestScheduledDispatchRechecksCreatorRights(t *testing.T) {
	s, _ := accountFixture(t)
	s.state.Schedules["restricted"] = Schedule{ID: "restricted", AccountID: "a", Principal: "agent", Enabled: true, Next: time.Now().Add(-time.Second), VersionID: "missing"}
	s.Tick(context.Background(), time.Now())
	sch := s.state.Schedules["restricted"]
	if sch.LastError != "operation not granted to this principal" || sch.LastJob != "" {
		t.Fatal("scheduler bypassed creator rights", sch)
	}
	s.state.Schedules["old-revision"] = Schedule{ID: "old-revision", AccountID: "a", Principal: "owner", AccountRevision: 0, Enabled: true, Next: time.Now().Add(-time.Second), VersionID: "missing"}
	s.Tick(context.Background(), time.Now())
	if s.state.Schedules["old-revision"].LastError != "schedule authority revision changed" {
		t.Fatal("revision zero bypassed authority recheck")
	}
}

// This exercises an actual compiled process under the macOS sandbox. Its local
// server is test-owned; it performs no production transaction.
func TestDisconnectCancelsRunningSandboxedWorkflow(t *testing.T) {
	compiler := os.Getenv("WORKFLOW_TEST_GO")
	if compiler == "" || runtime.GOOS != "darwin" {
		t.Skip("requires configured Go compiler and macOS sandbox")
	}
	started := make(chan struct{}, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		w.Write([]byte("ok"))
	}))
	defer server.Close()
	s, _ := accountFixture(t)
	s.Workflows.Go = compiler
	source := `package main
import("encoding/json";"os";"fmt";"net/http";"time")
func main(){var in struct{Delay bool};json.NewDecoder(os.Stdin).Decode(&in);if in.Delay{r,e:=http.Get("` + server.URL + `");if e!=nil{panic(e)};r.Body.Close();time.Sleep(30*time.Second)};fmt.Println("{\"done\":true}")}`
	v, err := s.Workflows.Create(workflow.Spec{Name: "cancel-authority", AccountID: "a", Mode: "http", ReadOnly: true, TimeoutSeconds: 60, AllowedOrigins: []string{server.URL}, Evidence: []string{"synthetic/event"}, Source: source})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Workflows.Build(context.Background(), v.ID); err != nil {
		t.Fatal(err)
	}
	cases := []workflow.Validation{{Input: json.RawMessage(`{"case":1}`), Expected: json.RawMessage(`{"done":true}`)}, {Input: json.RawMessage(`{"case":2}`), Expected: json.RawMessage(`{"done":true}`)}}
	if _, err = s.Workflows.Validate(context.Background(), v.ID, cases); err != nil {
		t.Fatal(err)
	}
	result, err := s.Call(context.Background(), "owner", "workflow.run", map[string]any{"account_id": "a", "version_id": v.ID, "input": map[string]any{"Delay": true}})
	if err != nil {
		t.Fatal(err)
	}
	job := result.(Job)
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("sandboxed workflow did not start")
	}
	start := time.Now()
	if _, err = s.Call(context.Background(), "owner", "account.disconnect", map[string]any{"account_id": "a"}); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("disconnect did not cancel process promptly")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.Jobs[job.ID].State != "canceled" || len(s.jobDone) != 0 || s.leases["env-a"] != "" {
		t.Fatal("disconnect returned before owned process settled")
	}
}

func TestCallerCancellationDoesNotAbandonCommittedAccountChange(t *testing.T) {
	s, _ := accountFixture(t)
	old, release, _, _, err := s.admitAccount(context.Background(), "agent", "a", "evidence.search")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	returned := make(chan error, 1)
	go func() {
		_, err := s.Call(ctx, "owner", "account.disconnect", map[string]any{"account_id": "a"})
		returned <- err
	}()
	select {
	case <-old.Done():
	case <-time.After(time.Second):
		t.Fatal("disconnect not committed")
	}
	cancel()
	if err = <-returned; err == nil {
		t.Fatal("canceled caller reported completed cleanup")
	}
	view, _ := s.accountView("owner", "a")
	if !view.Quiescing || view.Account.State != "disconnected" {
		t.Fatal("committed policy lost", view)
	}
	release()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		view, _ = s.accountView("owner", "a")
		if !view.Quiescing {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("cleanup stopped with caller")
}
func TestUnverifiedBrowserCleanupRemainsFencedAfterRestart(t *testing.T) {
	s, root := accountFixture(t)
	a := s.state.Accounts["a"]
	a.Updated = time.Now().UTC()
	a.State = "disconnected"
	a.ChangePending = true
	a.ChangeError = "cleanup failed"
	s.state.Accounts["a"] = a
	s.state.Captures["uncertain"] = CaptureRecord{RunID: "uncertain", AccountID: "a", State: "failed", Ended: a.Updated.Add(time.Second), CleanupError: "test-owned runtime did not acknowledge termination"}
	if err := s.save(); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s2, err := New(root, "go", "cua")
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	view, err := s2.accountView("owner", "a")
	if err != nil || !view.Quiescing || !view.Account.ChangePending || view.Account.ChangeError == "" {
		t.Fatal("restart hid teardown uncertainty", view, err)
	}
	if _, err = s2.Call(context.Background(), "owner", "account.reconnect", map[string]any{"account_id": "a"}); err == nil {
		t.Fatal("unverified browser cleanup permitted account reuse")
	}
}
