//go:build darwin

package service

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/cua"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/storage"
)

func TestSiteLoginRealIdentityHandoff(t *testing.T) {
	if os.Getenv("WORKFLOW_TEST_SITE_LOGIN_CRASH") != "1" {
		t.Skip("explicit actual Cua identity check with synthetic broker replies")
	}
	raw, err := os.ReadFile(os.Getenv("WORKFLOW_SPACES_BROWSER_CONFIG"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg cua.SpacesBrowserConfig
	if json.Unmarshal(raw, &cfg) != nil {
		t.Fatal("runtime config")
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	state, err := os.MkdirTemp(filepath.Join(root, "work"), "login-identity-")
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(state, "missing-go", "missing-direct")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.SpacesBrowser = cfg
	installSyntheticSiteLogin(s, cfg)
	ctx := context.Background()
	call := func(op string, args map[string]any) any {
		r, e := s.Call(ctx, "owner", op, args)
		if e != nil {
			t.Fatal(e)
		}
		return r
	}
	call("environment.put", map[string]any{"id": "env", "kind": "browser", "browser_runtime": "spaces", "profile": "identity-check", "origins": []string{"http://127.0.0.1:7320"}})
	call("account.put", map[string]any{"id": "a", "environment_id": "env", "sign_in_url": "http://127.0.0.1:7320/private", "identity_url": "http://127.0.0.1:7320/api/whoami", "expected_identity": "fixture-alice"})
	run := call("capture.start", map[string]any{"account_id": "a"}).(map[string]any)["run_id"].(string)
	args := map[string]any{"account_id": "a", "run_id": run, "expected_revision": 1}
	v := call("auth.login.request", args).(SiteLoginView)
	args["attempt_id"] = v.ID
	args["approved_in_cua"] = true
	v = call("auth.login.continue", args).(SiteLoginView)
	if v.Phase != "filled-unverified" || v.IdentityVerified {
		t.Fatal("synthetic fill promoted identity")
	}
	action := func(tool string, params map[string]any) map[string]any {
		return call("capture.action", map[string]any{"account_id": "a", "run_id": run, "tool": tool, "arguments": params}).(map[string]any)["result"].(map[string]any)
	}
	action("browser_navigate", map[string]any{"url": "http://127.0.0.1:7320/private"})
	signIn := func(identity string) {
		snapshot := action("get_browser_state", map[string]any{"snapshot_format": "semantic_v2"})
		ref := ""
		for _, value := range snapshot["refs"].([]any) {
			r := value.(map[string]any)
			if r["role"] == "button" && r["name"] == "Sign in as "+identity {
				ref = r["ref"].(string)
			}
		}
		if ref == "" {
			t.Fatal("fixture sign-in control missing")
		}
		action("browser_click", map[string]any{"ref": ref})
		for range 30 {
			snapshot = action("get_browser_state", map[string]any{"snapshot_format": "semantic_v2"})
			for _, value := range snapshot["content_refs"].([]any) {
				if value.(map[string]any)["name"] == "Signed in as "+identity {
					return
				}
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatal("fixture identity did not become visible")
	}
	signIn("fixture-bob")
	if _, err = s.Call(ctx, "owner", "auth.handoff", map[string]any{"account_id": "a", "run_id": run}); err == nil || !strings.Contains(err.Error(), "wrong active account") {
		t.Fatal("wrong identity accepted", err)
	}
	v = call("auth.login.get", map[string]any{"account_id": "a", "run_id": run}).(SiteLoginView)
	if v.Phase != "filled-unverified" || v.IdentityVerified || s.captures[run].SiteLogin == nil {
		t.Fatal("wrong identity released reservation")
	}
	signIn("fixture-alice")
	call("auth.handoff", map[string]any{"account_id": "a", "run_id": run})
	v = call("auth.login.get", map[string]any{"account_id": "a", "run_id": run}).(SiteLoginView)
	if v.Phase != "identity-verified" || !v.IdentityVerified || s.captures[run].SiteLogin != nil || s.state.Sessions["a"].Identity != "fixture-alice" {
		t.Fatal("correct identity did not persist and release")
	}
	if _, err = s.actionFor(ctx, "a", s.state.Environments["env"], map[string]any{"run_id": run, "tool": "browser_navigate", "arguments": map[string]any{"url": "http://127.0.0.1:7320/private"}}, ""); err != nil {
		t.Fatal("verified capture still reserved", err)
	}
	call("capture.stop", map[string]any{"account_id": "a", "run_id": run})
	if s.state.Captures[run].cleanupUnresolved() {
		t.Fatal("cleanup unresolved")
	}
	if err = storage.WriteJSON(filepath.Join(root, "outputs/site-login-identity-checks.json"), map[string]any{"passed": true, "scope": "Actual Cua fixture UI and independent Go cookie identity after synthetic broker pending/fill. No real Keyvault password delivery.", "checks": map[string]bool{"fill_not_identity": true, "wrong_account_refused_reservation_retained": true, "correct_identity_persisted": true, "verified_capture_released": true, "owned_browser_cleanup": true}}); err != nil {
		t.Fatal(err)
	}
}
