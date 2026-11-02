package service

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

func TestSessionReverificationExpiryAndAccountIsolation(t *testing.T) {
	identity := "alice"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "test=private" {
			w.WriteHeader(401)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"identity": identity})
	}))
	defer server.Close()
	s, _ := New(t.TempDir(), "go", "cua")
	a := Account{ID: "alice-account", ExpectedIdentity: "alice", IdentityURL: server.URL}
	material := SessionMaterial{Cookie: "test=private", Identity: "alice", Origin: server.URL, Expires: time.Now().Add(time.Minute)}
	b, _ := json.Marshal(material)
	ev, e := s.Evidence.Append(evidence.Event{RunID: "run", AccountID: a.ID, EnvironmentID: "env", Kind: "auth.handoff", Data: map[string]any{}}, b)
	if e != nil {
		t.Fatal(e)
	}
	s.state.Sessions[a.ID] = SessionRef{RunID: "run", Artifact: ev.Artifact, Identity: "alice", Expires: material.Expires}
	if _, e = s.session(context.Background(), a); e != nil {
		t.Fatal(e)
	}
	identity = "bob"
	if _, e = s.session(context.Background(), a); e == nil {
		t.Fatal("changed identity accepted")
	}
	identity = "alice"
	ref := s.state.Sessions[a.ID]
	ref.Expires = time.Now().Add(-time.Second)
	s.state.Sessions[a.ID] = ref
	if _, e = s.session(context.Background(), a); e == nil {
		t.Fatal("expired session accepted")
	}
	other := a
	other.ID = "bob-account"
	s.state.Sessions[other.ID] = SessionRef{RunID: "run", Artifact: ev.Artifact, Expires: time.Now().Add(time.Minute)}
	if _, e = s.session(context.Background(), other); e == nil {
		t.Fatal("cross-account session accepted")
	}
}
func TestContinueWithoutSessionIsBounded(t *testing.T) {
	s, _ := New(t.TempDir(), "go", "cua")
	a := Account{ID: "a"}
	env := Environment{ID: "env"}
	j := Job{ID: "j", AccountID: "a", State: "needs-sign-in"}
	s.state.Jobs[j.ID] = j
	for i := 0; i < 3; i++ {
		if _, e := s.recoverJob(context.Background(), a, env, "job.continue", map[string]any{"job_id": "j"}); e == nil {
			t.Fatal("missing session accepted")
		}
	}
	if s.state.Jobs["j"].State != "failed" || s.state.Jobs["j"].RecoveryAttempts != 3 {
		t.Fatal("retry bound not enforced")
	}
}
