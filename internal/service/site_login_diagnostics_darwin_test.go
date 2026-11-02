//go:build darwin

package service

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/cua"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/keyvault"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/storage"
)

// Actual Cua browsers and owner console, synthetic provider failure. This does
// not approve a real request or establish Keyvault password delivery.
func TestSiteLoginDiagnosticConsole(t *testing.T) {
	if os.Getenv("WORKFLOW_TEST_SITE_LOGIN_DIAGNOSTICS") != "1" {
		t.Skip("explicit actual Cua console check with synthetic provider refusal")
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(os.Getenv("WORKFLOW_SPACES_BROWSER_CONFIG"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg cua.SpacesBrowserConfig
	if json.Unmarshal(raw, &cfg) != nil {
		t.Fatal("runtime config")
	}
	state, err := os.MkdirTemp(filepath.Join(root, "work"), "login-diagnostics-")
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(state, "missing-go", "missing-direct")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.SpacesBrowser = cfg
	var dispatches atomic.Int32
	s.siteLoginFactory = func(b *cua.Browser, a Account, journal func(keyvault.LoginAttempt) error) (siteLoginSession, error) {
		p := keyvault.LoginPlan{Provider: keyvault.Config{Binary: cfg.CLI, Home: cfg.Home}, Account: a.ID, Revision: "1", URL: a.SignInURL, Actor: "owner", Space: "synthetic-provider", Session: b.Session, TargetID: b.TargetID, TabID: b.TabID}
		return keyvault.NewLogin(p, journal, func(context.Context) keyvault.Report { return keyvault.Report{RequestsReady: true} }, func(_ context.Context, p keyvault.LoginPlan, id string) ([]byte, error) {
			dispatches.Add(1)
			if id == "" {
				return json.Marshal(map[string]any{"status": "pending", "space": p.Space, "request_id": "private-synthetic-request", "url": p.URL})
			}
			return nil, keyvault.LoginProviderRefused
		})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	call := func(op string, args map[string]any) any {
		r, e := s.Call(ctx, "owner", op, args)
		if e != nil {
			t.Fatal(op, e)
		}
		return r
	}
	call("environment.put", map[string]any{"id": "env", "kind": "browser", "browser_runtime": "spaces", "profile": "login-diagnostics-" + evidence.ID(), "origins": []string{"http://127.0.0.1:7320"}})
	call("account.put", map[string]any{"id": "diagnostics", "environment_id": "env", "sign_in_url": "http://127.0.0.1:7320/private", "identity_url": "http://127.0.0.1:7320/api/whoami", "expected_identity": "fixture-alice"})
	task := call("task.create", map[string]any{"account_id": "diagnostics", "description": "Inspect saved-password failure", "expected": map[string]any{"outcome": "verified"}, "max_actions": 20}).(Task)
	task = call("task.start", map[string]any{"account_id": "diagnostics", "task_id": task.ID}).(Task)
	call("task.takeover", map[string]any{"account_id": "diagnostics", "task_id": task.ID, "reason": "Owner diagnostic check"})
	if _, err = s.ConfigureOwnerToken(); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(s.Handler(nil))
	defer server.Close()
	token, err := os.ReadFile(filepath.Join(state, "owner.token"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := cua.PrepareConfigured(ctx, filepath.Join(root, "work/venv/bin/cua-driver"), "login-diagnostic-console-"+evidence.ID(), "", &cua.BrowserSettings{Viewport: &cua.ViewportSettings{Width: 1200, Height: 900, DeviceScaleFactor: 1}})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	action := func(tool string, args map[string]any) map[string]any {
		r, e := b.Call(tool, args)
		if e != nil {
			t.Fatal(tool, e)
		}
		return r
	}
	find := func(role, label string) string {
		for range 40 {
			view := action("get_browser_state", map[string]any{"snapshot_format": "semantic_v2", "query": label})
			for _, item := range view["refs"].([]any) {
				ref := item.(map[string]any)
				name, _ := ref["name"].(string)
				if ref["role"] == role && strings.Contains(strings.Join(strings.Fields(name), " "), label) {
					return ref["ref"].(string)
				}
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatal("console control missing", label)
		return ""
	}
	click := func(label string) { action("browser_click", map[string]any{"ref": find("button", label)}) }
	observe := func(text string) map[string]any {
		for range 40 {
			view := action("get_browser_state", map[string]any{"snapshot_format": "semantic_v2"})
			raw, _ := json.Marshal(view)
			if strings.Contains(string(raw), text) {
				return view
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatal("console message absent", text)
		return nil
	}
	action("browser_navigate", map[string]any{"url": server.URL})
	action("browser_type", map[string]any{"ref": find("textbox", "Access token"), "text": strings.TrimSpace(string(token)), "replace": true})
	click("Connect to workspace")
	click("diagnostics fixture-alice")
	click("Inspect saved-password failure")
	click("Request saved-password sign-in")
	observe("Attempt started")
	observe("Provider requests can expire")
	click("I approved in Cua") // Acknowledges only the synthetic test provider.
	// Failed mutations display an error; reopening the task fetches fresh status.
	observe("login outcome uncertain")
	click("Inspect saved-password failure")
	view := observe("Cua refused or failed the sign-in request.")
	for _, item := range view["refs"].([]any) {
		ref := item.(map[string]any)
		name, _ := ref["name"].(string)
		if ref["role"] == "button" && (strings.Contains(name, "I approved in Cua") || name == "Request saved-password sign-in") {
			t.Fatal("uncertain attempt exposed replay control")
		}
	}
	_, images, err := b.CallMedia("get_browser_state", map[string]any{"snapshot_format": "semantic_v2", "include_screenshot": true})
	if err != nil || len(images) != 1 {
		t.Fatal("console screenshot", err)
	}
	pixels, err := base64.StdEncoding.DecodeString(images[0].Data)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(root, "outputs/site-login-diagnostics-console.png"), pixels, 0600); err != nil {
		t.Fatal(err)
	}
	status := call("auth.login.get", map[string]any{"account_id": "diagnostics", "run_id": task.RunID}).(SiteLoginView)
	if dispatches.Load() != 2 || status.FailureReason != "provider_refused" || status.IdentityVerified || status.StartedAt == nil {
		t.Fatal(status)
	}
	call("task.cancel", map[string]any{"account_id": "diagnostics", "task_id": task.ID})
	if s.state.Captures[task.RunID].cleanupUnresolved() {
		t.Fatal("owned browser cleanup unresolved")
	}
	if err = b.Close(); err != nil {
		t.Fatal(err)
	}
	report := map[string]any{"status": "passed", "scope": "Real Cua owned browser and console with synthetic provider refusal; no actual approval or password delivery.", "checks": map[string]bool{"pending_start_time_visible": true, "expiry_limitation_visible": true, "explicit_continuation": true, "refusal_reason_visible": true, "replay_controls_absent": true, "two_synthetic_dispatches_only": true, "identity_unverified": true, "owned_browsers_closed": true}, "login": status}
	if err = storage.WriteJSON(filepath.Join(root, "outputs/site-login-diagnostics-console.json"), report); err != nil {
		t.Fatal(err)
	}
}
