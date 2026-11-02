package service

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

const testBearer = "fixture-private-bearer-token-123456"

func TestBearerIdentityClaimAdmissionPersistenceAndRecheck(t *testing.T) {
	var body atomic.Value
	body.Store(`{"identity":"decoy","data":{"subject":"alice"}}`)
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testBearer {
			t.Error("credential missing")
		}
		fmt.Fprint(w, body.Load().(string))
	}))
	defer provider.Close()
	root := t.TempDir()
	s, err := New(root, "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { s.Close() }()
	ctx := context.Background()
	if _, err = s.Call(ctx, "owner", "environment.put", map[string]any{"id": "env", "kind": "browser", "origins": []string{provider.URL}}); err != nil {
		t.Fatal(err)
	}
	args := map[string]any{"id": "a", "environment_id": "env", "credential_mode": "bearer", "identity_url": provider.URL + "/identity", "expected_identity": "alice", "bearer_identity_claim": []string{"data", "subject"}}
	for _, bad := range []any{nil, []string{}, []string{""}, []string{strings.Repeat("x", 129)}, "identity"} {
		args["bearer_identity_claim"] = bad
		if _, err = s.Call(ctx, "owner", "account.put", args); err == nil {
			t.Fatal("invalid identity path admitted", bad)
		}
	}
	args["bearer_identity_claim"] = []string{"data", "subject"}
	args["credential_mode"] = ""
	if _, err = s.Call(ctx, "owner", "account.put", args); err == nil {
		t.Fatal("bearer path admitted for cookie account")
	}
	args["credential_mode"] = "bearer"
	if _, err = s.Call(ctx, "owner", "account.put", args); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Call(ctx, "owner", "account.credential.import", credentialArgs(testBearer, 1)); err != nil {
		t.Fatal(err)
	}
	a := s.state.Accounts["a"]
	if _, err = s.session(ctx, a); err != nil {
		t.Fatal(err)
	}
	body.Store(`{"identity":"alice","data":{"subject":"bob"}}`)
	if _, err = s.session(ctx, a); err == nil {
		t.Fatal("execution recheck fell back to top-level identity")
	}
	ref := s.state.Sessions["a"]
	if _, err = s.Call(ctx, "owner", "account.credential.import", credentialArgs(testBearer, a.Revision)); err == nil {
		t.Fatal("replacement accepted wrong declared identity")
	}
	if s.state.Sessions["a"] != ref {
		t.Fatal("failed replacement changed credential")
	}
	args["bearer_identity_claim"] = []string{"identity"}
	if _, err = s.Call(ctx, "owner", "account.put", args); err == nil {
		t.Fatal("immutable account path changed")
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = New(root, "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	a = s.state.Accounts["a"]
	if len(a.BearerIdentityClaim) != 2 || a.BearerIdentityClaim[1] != "subject" {
		t.Fatal("path not persisted")
	}
	if _, err = s.session(ctx, a); err == nil {
		t.Fatal("restart lost declared identity enforcement")
	}
	body.Store(`{"data":{"subject":"alice"}}`)
	if _, err = s.session(ctx, a); err != nil {
		t.Fatal(err)
	}
}

func credentialFixture(t *testing.T) (*Service, string, *httptest.Server) {
	t.Helper()
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("Authorization") {
		case "Bearer " + testBearer, "Bearer " + testBearer + "-new":
			fmt.Fprint(w, `{"identity":"alice"}`)
		case "Bearer " + testBearer + "-bob":
			fmt.Fprint(w, `{"identity":"bob"}`)
		default:
			w.WriteHeader(401)
		}
	}))
	t.Cleanup(provider.Close)
	root := t.TempDir()
	s, err := New(root, "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	call := func(op string, args map[string]any) {
		t.Helper()
		if _, err := s.Call(context.Background(), "owner", op, args); err != nil {
			t.Fatal(err)
		}
	}
	call("environment.put", map[string]any{"id": "env", "kind": "browser", "origins": []string{provider.URL}})
	call("account.put", map[string]any{"id": "a", "environment_id": "env", "principals": []string{"agent"}, "credential_mode": "bearer", "identity_url": provider.URL + "/identity", "expected_identity": "alice"})
	return s, root, provider
}
func credentialArgs(secret string, revision uint64) map[string]any {
	return map[string]any{"account_id": "a", "secret": secret, "expected_revision": revision, "expires_in_seconds": 3600}
}
func TestCredentialImportRotationScopeAndRestart(t *testing.T) {
	s, root, _ := credentialFixture(t)
	ctx := context.Background()
	for _, op := range []string{"account.credential.import", "account.credential.status"} {
		if _, err := s.Call(ctx, "agent", op, credentialArgs(testBearer, 1)); err == nil {
			t.Fatal("delegated credential access")
		}
	}
	if _, err := s.Call(ctx, "owner", "account.credential.import", credentialArgs(testBearer+"-bob", 1)); err == nil {
		t.Fatal("wrong identity admitted")
	}
	if len(s.state.Sessions) != 0 || s.state.Accounts["a"].Revision != 1 {
		t.Fatal("failed verification changed authority")
	}
	out, err := s.Call(ctx, "owner", "account.credential.import", credentialArgs(testBearer, 1))
	if err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(out)
	if strings.Contains(string(data), testBearer) {
		t.Fatal("secret returned")
	}
	first := s.state.Sessions["a"]
	if first.Kind != "bearer" || s.state.Accounts["a"].Revision != 2 {
		t.Fatal("credential metadata missing")
	}
	if _, err = s.artifact("a", map[string]any{"event_ref": first.RunID + "/" + evidenceRowsTest(t, s.Evidence, "a", evidence.Query{RunID: first.RunID, Limit: 200})[0].ID}); err == nil {
		t.Fatal("protected credential downloadable")
	}
	if _, err = s.Call(ctx, "owner", "account.credential.import", credentialArgs(testBearer+"-new", 1)); err == nil {
		t.Fatal("stale revision accepted")
	}
	// A failed state replacement must preserve the old executable credential.
	path := filepath.Join(root, "state.json")
	original, _ := os.ReadFile(path)
	os.Remove(path)
	os.Mkdir(path, 0700)
	if _, err = s.Call(ctx, "owner", "account.credential.import", credentialArgs(testBearer+"-new", 2)); err == nil {
		t.Fatal("failed state rename accepted")
	}
	os.Remove(path)
	os.WriteFile(path, original, 0600)
	if s.state.Sessions["a"] != first {
		t.Fatal("failed replacement changed session")
	}
	// Waiting jobs can continue explicitly after rotation; active jobs block it.
	s.state.Jobs["waiting"] = Job{ID: "waiting", AccountID: "a", State: "needs-sign-in"}
	if _, err = s.Call(ctx, "owner", "account.credential.import", credentialArgs(testBearer+"-new", 2)); err != nil {
		t.Fatal(err)
	}
	if s.state.Jobs["waiting"].State != "needs-sign-in" {
		t.Fatal("waiting job silently replayed or canceled")
	}
	if _, err = s.Evidence.Raw("a", first.RunID, first.Artifact); err == nil {
		t.Fatal("retired credential retained")
	}
	current := s.state.Sessions["a"]
	a := s.state.Accounts["a"]
	material, err := s.session(ctx, a)
	if err != nil || material.Bearer != testBearer+"-new" {
		t.Fatal("current credential unavailable", err)
	}
	if _, err = s.Evidence.Raw("other", current.RunID, current.Artifact); err == nil {
		t.Fatal("cross-account credential read")
	}
	// No plaintext key should be stored in any state/journal/audit/raw file.
	filepath.WalkDir(root, func(path string, d os.DirEntry, e error) error {
		if e == nil && !d.IsDir() {
			b, _ := os.ReadFile(path)
			if strings.Contains(string(b), testBearer) {
				t.Error("plaintext credential stored", path)
			}
		}
		return nil
	})
	s.Close()
	reopened, err := New(root, "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if _, err = reopened.session(ctx, reopened.state.Accounts["a"]); err != nil {
		t.Fatal("credential failed after restart", err)
	}
	if _, err = reopened.Call(ctx, "owner", "account.session.clear", map[string]any{"account_id": "a"}); err != nil {
		t.Fatal(err)
	}
	if _, err = reopened.Evidence.Raw("a", current.RunID, current.Artifact); err == nil {
		t.Fatal("cleared credential retained")
	}
	if _, err = reopened.session(ctx, reopened.state.Accounts["a"]); err == nil {
		t.Fatal("cleared credential executed")
	}
}
func TestCredentialBusyExpiryAndWorkflowBoundary(t *testing.T) {
	s, _, _ := credentialFixture(t)
	ctx := context.Background()
	s.mu.Lock()
	s.state.Jobs["active"] = Job{ID: "active", AccountID: "a", State: "running"}
	s.mu.Unlock()
	if _, err := s.Call(ctx, "owner", "account.credential.import", credentialArgs(testBearer, 1)); err == nil {
		t.Fatal("rotation during active job")
	}
	s.mu.Lock()
	delete(s.state.Jobs, "active")
	s.mu.Unlock()
	if _, err := s.Call(ctx, "owner", "account.credential.import", credentialArgs(testBearer, 1)); err != nil {
		t.Fatal(err)
	}
	a := s.state.Accounts["a"]
	env := s.state.Environments[a.EnvironmentID]
	for _, spec := range []workflow.Spec{{Mode: "http", Transport: "direct", ReadOnly: true, RequiresAuth: true}, {Mode: "hybrid", Transport: "hybrid", ReadOnly: true, RequiresAuth: true}, {Mode: "http", Transport: "broker", ReadOnly: false, RequiresAuth: true}} {
		if _, err := authorizedHTTPRules(a, env, "owner", spec); err == nil {
			t.Fatal("unsupported bearer contract")
		}
	}
	if _, err := s.handoffMaterial(ctx, a, env, "missing"); err == nil {
		t.Fatal("cookie handoff replaced bearer")
	}
	ref := s.state.Sessions["a"]
	ref.Expires = time.Now().Add(-time.Second)
	s.state.Sessions["a"] = ref
	if _, err := s.session(ctx, a); err == nil {
		t.Fatal("expired credential admitted")
	}
}
