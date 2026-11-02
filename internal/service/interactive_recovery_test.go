package service

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/collector"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

func TestInteractiveAuthenticationContract(t *testing.T) {
	env := interactiveEnvironment()
	env.Profile = "isolated-auth"
	a := Account{ExpectedIdentity: "alice", IdentityURL: "http://127.0.0.1:7320/api/whoami", SignInURL: "http://127.0.0.1:7320/private"}
	spec := workflow.Spec{Mode: "interactive", Transport: "cua", ReadOnly: true, RequiresAuth: true, Operations: []string{"browser.snapshot"}, InteractivePolicySHA256: interactivePolicyHash(env)}
	if err := authorizeInteractive(a, env, "owner", spec); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*Account, *Environment){
		func(a *Account, e *Environment) { a.ExpectedIdentity = "" },
		func(a *Account, e *Environment) { e.Profile = "" },
		func(a *Account, e *Environment) { a.IdentityURL = "https://example.com/identity" },
		func(a *Account, e *Environment) { a.SignInURL = "http://127.0.0.1:7321/login" },
		func(a *Account, e *Environment) { a.IdentityURL = "http://user:secret@127.0.0.1:7320/identity" },
	} {
		badA, badEnv := a, env
		change(&badA, &badEnv)
		if authorizeInteractive(badA, badEnv, "owner", spec) == nil {
			t.Fatal("invalid authentication contract accepted")
		}
	}
	spec.RequiresAuth = false
	if authorizeInteractive(a, env, "owner", spec) == nil {
		t.Fatal("identity bypass accepted")
	}
}
func TestInteractiveRecoveryOperatorFenceAndTerminalCapture(t *testing.T) {
	s, _ := accountFixture(t)
	c := &Capture{Scope: collector.Scope{RunID: "recovery", AccountID: "a", EnvironmentID: "env-a"}, WorkflowOwner: "job", RecoveryJobID: "job"}
	s.captures["recovery"] = c
	s.state.Captures["recovery"] = CaptureRecord{RunID: "recovery", AccountID: "a", State: "running"}
	s.state.Jobs["job"] = Job{ID: "job", AccountID: "a", State: "needs-sign-in", CaptureRunID: "recovery", InteractiveRecovery: true}
	t.Cleanup(func() { delete(s.captures, "recovery") })
	args := map[string]any{"run_id": "recovery", "tool": "unsupported", "owner": "operator"}
	if _, err := s.action(context.Background(), "a", Environment{}, args); err == nil || !strings.Contains(err.Error(), "reserved") {
		t.Fatal("agent bypassed paused owner fence", err)
	}
	if _, err := s.actionFor(context.Background(), "a", Environment{}, args, "operator"); err == nil || !strings.Contains(err.Error(), "unsupported") {
		t.Fatal("owner was denied paused control", err)
	}
	j := s.state.Jobs["job"]
	j.State = "running"
	s.state.Jobs["job"] = j
	if _, err := s.actionFor(context.Background(), "a", Environment{}, args, "operator"); err == nil || !strings.Contains(err.Error(), "reserved") {
		t.Fatal("owner raced running Go", err)
	}
	j.State = "needs-sign-in"
	s.state.Jobs["job"] = j
	if err := s.terminalCapture("recovery", "interrupted", "timeout", nil); err != nil {
		t.Fatal(err)
	}
	if s.state.Jobs["job"].State != "failed" || s.state.Jobs["job"].InteractiveRecovery {
		t.Fatal("ended browser left resumable job")
	}
}
func TestRestartDoesNotClaimInteractiveContinuation(t *testing.T) {
	s, root := accountFixture(t)
	s.state.Jobs["paused"] = Job{ID: "paused", AccountID: "a", State: "needs-sign-in", CaptureRunID: "lost", InteractiveRecovery: true}
	if err := s.save(); err != nil {
		t.Fatal(err)
	}
	s.Close()
	reopened, err := New(root, "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	j := reopened.state.Jobs["paused"]
	if j.State != "failed" || j.InteractiveRecovery || !strings.Contains(j.Error, "restarted") {
		t.Fatal("restart claimed original browser", j)
	}
}

func TestResumedWorkerJoinsExistingCleanupBeforeLeaseRelease(t *testing.T) {
	for _, state := range []string{"canceled", "queued"} {
		t.Run(state, func(t *testing.T) {
			s, _ := accountFixture(t)
			a := s.state.Accounts["a"]
			env := s.state.Environments[a.EnvironmentID]
			done := make(chan struct{})
			s.captureDone["recovery"] = done
			t.Cleanup(func() {
				s.mu.Lock()
				defer s.mu.Unlock()
				select {
				case <-done:
				default:
					close(done)
				}
				delete(s.captureDone, "recovery")
			})
			s.state.Captures["recovery"] = CaptureRecord{RunID: "recovery", AccountID: a.ID, EnvironmentID: env.ID, State: "stopping"}
			// The queued case fails to load its missing version before entering Go.
			j := Job{ID: "resumed", AccountID: a.ID, CaptureRunID: "recovery", State: state, VersionID: "missing"}
			s.state.Jobs[j.ID] = j
			s.leases[env.ID] = j.ID
			finished := make(chan struct{})
			ticket, err := s.execution.Reserve(256)
			if err != nil {
				t.Fatal(err)
			}
			go func() {
				defer ticket.Release()
				s.runJob(context.Background(), func() {}, a, env, j, ticket)
				close(finished)
			}()
			select {
			case <-finished:
				t.Fatal("resumed worker escaped ongoing teardown")
			case <-time.After(30 * time.Millisecond):
			}
			s.mu.Lock()
			if s.leases[env.ID] != j.ID {
				t.Error("lease released before cleanup")
			}
			r := s.state.Captures["recovery"]
			r.State = "completed"
			s.state.Captures["recovery"] = r
			close(done)
			delete(s.captureDone, "recovery")
			s.mu.Unlock()
			select {
			case <-finished:
			case <-time.After(time.Second):
				t.Fatal("worker failed to join completed teardown")
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.leases[env.ID] != "" {
				t.Fatal("lease retained after cleanup")
			}
			if state == "queued" && s.state.Jobs[j.ID].State != "failed" {
				t.Fatal("missing workflow did not fail")
			}
		})
	}
}
