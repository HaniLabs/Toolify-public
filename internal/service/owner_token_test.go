package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/storage"
)

func ownerTestService(t *testing.T) (*Service, string, OwnerTokenStatus) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("private owner file ACL unavailable")
	}
	root := t.TempDir()
	old := strings.Repeat("a", 64)
	if e := os.WriteFile(filepath.Join(root, "owner.token"), []byte(old), 0600); e != nil {
		t.Fatal(e)
	}
	s, e := New(root, "go", "cua")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { s.Close() })
	status, e := s.ConfigureOwnerToken()
	if e != nil {
		t.Fatal(e)
	}
	return s, old, status
}
func ownerRequest(h http.Handler, token, op string, args map[string]any) *httptest.ResponseRecorder {
	raw, _ := json.Marshal(Request{Operation: op, Arguments: args})
	req := httptest.NewRequest("POST", "http://127.0.0.1:7317/v1/call", bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer "+token)
	out := httptest.NewRecorder()
	h.ServeHTTP(out, req)
	return out
}
func TestOwnerRotationLiveRestartAndNoFallback(t *testing.T) {
	s, old, status := ownerTestService(t)
	h := s.Handler(map[string]string{old: "owner", "legacy": "reader", "wfo_" + strings.Repeat("f", 64): "owner"})
	if ownerRequest(h, old, "owner.token.status", nil).Code != 200 {
		t.Fatal("legacy bootstrap unavailable")
	}
	issued, e := s.Call(context.Background(), "owner", "principal.token.create", map[string]any{"principal": "reader"})
	if e != nil {
		t.Fatal(e)
	}
	managed := issued.(map[string]any)["token"].(string)
	if ownerRequest(h, "legacy", "owner.token.rotate", map[string]any{"expected_fingerprint": status.Fingerprint}).Code == 200 {
		t.Fatal("non-owner rotation")
	}
	rotated := ownerRequest(h, old, "owner.token.rotate", map[string]any{"expected_fingerprint": status.Fingerprint})
	if rotated.Code != 200 {
		t.Fatal(rotated.Body.String())
	}
	current, e := readOwnerToken(status.TokenFile)
	if e != nil || current == old {
		t.Fatal("replacement missing", e)
	}
	if strings.Contains(rotated.Body.String(), current) || strings.Contains(rotated.Body.String(), old) {
		t.Fatal("secret in rotation response")
	}
	if ownerRequest(h, old, "capabilities", nil).Code != 401 || ownerRequest(h, current, "capabilities", nil).Code != 200 {
		t.Fatal("live authority not replaced")
	}
	if ownerRequest(h, "wfo_"+strings.Repeat("f", 64), "capabilities", nil).Code != 401 {
		t.Fatal("reserved owner alias fallback")
	}
	for _, token := range []string{managed, "legacy"} {
		if ownerRequest(h, token, "capabilities", nil).Code != 200 {
			t.Fatal("non-owner credential changed")
		}
	}
	if ownerRequest(h, current, "owner.token.rotate", map[string]any{"expected_fingerprint": status.Fingerprint}).Code == 200 {
		t.Fatal("stale rotation repeated")
	}
	audit, e := os.ReadFile(filepath.Join(s.root, "audit.jsonl"))
	if e != nil || bytes.Contains(audit, []byte(current)) || bytes.Contains(audit, []byte(old)) {
		t.Fatal("audit secret disclosure", e)
	}
	if !bytes.Contains(audit, []byte(`"phase":"started"`)) || !bytes.Contains(audit, []byte(`"phase":"committed"`)) {
		t.Fatal("durable attempt/completion audit missing")
	}
	s.Close()
	next, e := New(s.root, "go", "cua")
	if e != nil {
		t.Fatal(e)
	}
	defer next.Close()
	after, e := next.ConfigureOwnerToken()
	if e != nil || after.Fingerprint != tokenDigest(current) || !after.FileMatches {
		t.Fatal("restart authority changed", e)
	}
	if ownerRequest(next.Handler(nil), old, "capabilities", nil).Code != 401 || ownerRequest(next.Handler(nil), current, "capabilities", nil).Code != 200 {
		t.Fatal("restart accepted old authority")
	}
}
func TestOwnerRotationCompareAndSwapConcurrent(t *testing.T) {
	s, _, status := ownerTestService(t)
	results := make(chan error, 2)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, e := s.Call(context.Background(), "owner", "owner.token.rotate", map[string]any{"expected_fingerprint": status.Fingerprint})
			results <- e
		}()
	}
	wg.Wait()
	close(results)
	success := 0
	for e := range results {
		if e == nil {
			success++
		}
	}
	if success != 1 {
		t.Fatal("concurrent rotation committed twice", success)
	}
}
func TestOwnerRotationPersistenceCommitPoint(t *testing.T) {
	for _, committed := range []bool{false, true} {
		t.Run(map[bool]string{false: "before-rename", true: "after-rename"}[committed], func(t *testing.T) {
			s, old, status := ownerTestService(t)
			s.ownerTokenWrite = func(path string, raw []byte) (bool, error) {
				if committed {
					if _, e := storage.WriteCommitted(path, raw); e != nil {
						t.Fatal(e)
					}
				}
				return committed, errors.New("injected storage failure")
			}
			result, e := s.Call(context.Background(), "owner", "owner.token.rotate", map[string]any{"expected_fingerprint": status.Fingerprint})
			token, readErr := readOwnerToken(status.TokenFile)
			if readErr != nil {
				t.Fatal(readErr)
			}
			if committed {
				r := result.(OwnerTokenStatus)
				if e != nil || !r.Rotated || r.Warning == "" || token == old {
					t.Fatal(result, e)
				}
			} else if e == nil || token != old {
				t.Fatal("uncommitted write changed authority", e)
			}
			_, ok := s.ownerAuthentication(token)
			if !ok {
				t.Fatal("disk and memory disagree")
			}
			_, oldAccepted := s.ownerAuthentication(old)
			if oldAccepted == committed {
				t.Fatal("wrong credential remained active")
			}
		})
	}
}
func TestOwnerRotationPrivateFileAndDrift(t *testing.T) {
	s, old, status := ownerTestService(t)
	for _, raw := range []string{"", strings.Repeat("z", 64), strings.Repeat("x", 200), "wfp_" + strings.Repeat("a", 64)} {
		p := filepath.Join(t.TempDir(), "owner.token")
		os.WriteFile(p, []byte(raw), 0600)
		if _, e := readOwnerToken(p); e == nil {
			t.Fatal("malformed owner accepted")
		}
	}
	os.Chmod(status.TokenFile, 0644)
	if _, e := s.Call(context.Background(), "owner", "owner.token.rotate", map[string]any{"expected_fingerprint": status.Fingerprint}); e == nil {
		t.Fatal("public file replaced")
	}
	os.Chmod(status.TokenFile, 0600)
	replacement := strings.Repeat("b", 64)
	os.WriteFile(status.TokenFile, []byte(replacement), 0600)
	out, e := s.Call(context.Background(), "owner", "owner.token.status", nil)
	if e != nil || out.(OwnerTokenStatus).FileMatches {
		t.Fatal("drift hidden")
	}
	if _, e = s.Call(context.Background(), "owner", "owner.token.rotate", map[string]any{"expected_fingerprint": status.Fingerprint}); e == nil {
		t.Fatal("external token overwritten")
	}
	_, accepted := s.ownerAuthentication(old)
	if !accepted {
		t.Fatal("external edit silently changed live authority")
	}
	target := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(target, []byte(old), 0600)
	os.Remove(status.TokenFile)
	os.Symlink(target, status.TokenFile)
	if _, e = readOwnerToken(status.TokenFile); e == nil {
		t.Fatal("symlink accepted")
	}
}
