// Real Cua console creation and account-specific named-profile persistence.
// The console driver is separate from service captures, so bearer tokens are
// never copied into the product evidence journal. Fixture data is synthetic.
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/cua"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/service"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}
func main() {
	root, err := os.Getwd()
	must(err)
	stateDir := filepath.Join(root, "work", "permissions-"+evidence.ID())
	must(os.MkdirAll(stateDir, 0700))
	report := map[string]any{"status": "incomplete", "scope": "owner console permission editing, optimistic concurrency, revocation and owned browser cleanup; controlled local fixture", "state_directory": stateDir}
	defer func() {
		raw, _ := json.MarshalIndent(report, "", "  ")
		os.WriteFile(filepath.Join(root, "outputs/account-permissions-verification.json"), raw, 0600)
	}()
	fixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		fmt.Fprint(w, `<!doctype html><title>Account isolation fixture</title><h1>Account isolation fixture</h1><button onclick="localStorage.setItem('permissions-marker','account-a');document.cookie='permissions-marker=account-a; Max-Age=3600; Path=/';location.reload()">Save account marker</button><pre id="result"></pre><script>document.querySelector('#result').textContent=JSON.stringify({storage:localStorage.getItem('permissions-marker'),persistent_marker:document.cookie.includes('permissions-marker=account-a')})</script>`)
	}))
	defer fixture.Close()
	ownerToken := evidence.ID() + evidence.ID()
	readerToken := evidence.ID() + evidence.ID()
	var s *service.Service
	var server *httptest.Server
	start := func() {
		s, err = service.New(stateDir, filepath.Join(root, "work/tools/go/bin/go"), filepath.Join(root, "work/venv/bin/cua-driver"))
		must(err)
		server = httptest.NewServer(s.Handler(map[string]string{ownerToken: "owner", readerToken: "reader"}))
	}
	start()
	defer func() { server.Close(); must(s.Close()) }()
	api := func(op string, args map[string]any) map[string]any {
		raw, _ := json.Marshal(map[string]any{"operation": op, "arguments": args})
		req, e := http.NewRequest("POST", server.URL+"/v1/call", bytes.NewReader(raw))
		must(e)
		req.Header.Set("Authorization", "Bearer "+ownerToken)
		req.Header.Set("Content-Type", "application/json")
		client := http.Client{Timeout: 2 * time.Minute}
		response, e := client.Do(req)
		must(e)
		defer response.Body.Close()
		var value map[string]any
		must(json.NewDecoder(response.Body).Decode(&value))
		if response.StatusCode != 200 {
			panic(fmt.Sprintf("API %s: %v", op, value))
		}
		return value["result"].(map[string]any)
	}
	browser, err := cua.PrepareConfigured(context.Background(), filepath.Join(root, "work/venv/bin/cua-driver"), "permissions-console-"+evidence.ID(), "", &cua.BrowserSettings{Viewport: &cua.ViewportSettings{Width: 1200, Height: 900, DeviceScaleFactor: 1}})
	must(err)
	defer func() { must(browser.Close()) }()
	call := func(name string, args map[string]any) map[string]any {
		v, e := browser.Call(name, args)
		must(e)
		return v
	}
	snapshot := func() map[string]any {
		return call("get_browser_state", map[string]any{"snapshot_format": "semantic_v2"})
	}
	find := func(role, label string) string {
		for attempt := 0; attempt < 35; attempt++ {
			v := call("get_browser_state", map[string]any{"snapshot_format": "semantic_v2", "query": label})
			refs, _ := v["refs"].([]any)
			for _, raw := range refs {
				node := raw.(map[string]any)
				if node["role"] == role && node["name"] == label {
					return node["ref"].(string)
				}
			}
			time.Sleep(200 * time.Millisecond)
		}
		panic("Observed control unavailable: " + label)
	}
	click := func(label string) { call("browser_click", map[string]any{"ref": find("button", label)}) }
	fill := func(label, text string) {
		call("browser_type", map[string]any{"ref": find("textbox", label), "text": text, "replace": true})
	}
	waitText := func(text string) {
		for attempt := 0; attempt < 35; attempt++ {
			raw, _ := json.Marshal(snapshot())
			if bytes.Contains(raw, []byte(text)) {
				return
			}
			time.Sleep(200 * time.Millisecond)
		}
		panic("Visible text missing: " + text)
	}
	login := func(token string) {
		call("browser_navigate", map[string]any{"url": server.URL})
		fill("Access token", token)
		click("Connect to workspace")
	}
	// Two isolated accounts share an existing reader token, never token material.
	api("environment.put", map[string]any{"id": "env-a", "kind": "browser", "profile": "permissions-profile-" + evidence.ID(), "origins": []string{fixture.URL}, "http_rules": []any{map[string]any{"id": "fixture.lookup", "url": fixture.URL + "/value", "method": "GET", "network": "loopback", "read_only": true, "max_calls": 2, "max_response_bytes": 8192}}})
	api("account.put", map[string]any{"id": "account-a", "environment_id": "env-a"})
	api("account.create", map[string]any{"id": "account-b", "origins": []string{fixture.URL}})
	api("account.access", map[string]any{"account_id": "account-b", "principals": []string{"reader"}})
	readerCall := func(op string, args map[string]any) (map[string]any, int) {
		raw, _ := json.Marshal(map[string]any{"operation": op, "arguments": args})
		req, e := http.NewRequest("POST", server.URL+"/v1/call", bytes.NewReader(raw))
		must(e)
		req.Header.Set("Authorization", "Bearer "+readerToken)
		req.Header.Set("Content-Type", "application/json")
		response, e := http.DefaultClient.Do(req)
		must(e)
		defer response.Body.Close()
		var value map[string]any
		must(json.NewDecoder(response.Body).Decode(&value))
		return value, response.StatusCode
	}
	checkReader := func(op, id string, allowed bool) {
		_, status := readerCall(op, map[string]any{"account_id": id})
		if (status == 200) != allowed {
			panic(fmt.Sprintf("reader permission mismatch %s %s %d", op, id, status))
		}
	}
	login(ownerToken)
	click("Manage access")
	fill("App or agent principal", "reader")
	click("Edit permissions")
	click("Use scoped reads")
	call("browser_click", map[string]any{"ref": find("checkbox", "fixture.lookup")})
	click("Apply permissions and stop account work")
	waitText("Account policy updated.")
	checkReader("account.get", "account-a", true)
	checkReader("task.create", "account-a", false)
	first := api("account.get", map[string]any{"account_id": "account-a"})
	firstPolicy := first["account"].(map[string]any)
	if len(firstPolicy["http_operations"].(map[string]any)["reader"].([]any)) != 1 {
		panic("HTTP grant not saved")
	}
	// Keep an edit open while another owner client adds a second principal.
	click("Manage access")
	click("Edit access for reader")
	click("Clear permissions")
	newer := api("account.access", map[string]any{"account_id": "account-a", "expected_revision": firstPolicy["revision"], "principals": []string{"reader", "auditor"}, "grants": firstPolicy["grants"], "http_operations": firstPolicy["http_operations"]})
	click("Apply permissions and stop account work")
	waitText("account revision changed or invalid")
	current := api("account.get", map[string]any{"account_id": "account-a"})["account"].(map[string]any)
	if current["revision"] != newer["account"].(map[string]any)["revision"] || len(current["principals"].([]any)) != 2 {
		panic("stale editor overwrote policy")
	}
	click("Reload saved permissions")
	click("Edit access for reader")
	click("Clear permissions")
	click("Apply permissions and stop account work")
	waitText("Account policy updated.")
	checkReader("account.get", "account-a", false)
	checkReader("account.get", "account-b", true)
	denied := api("account.get", map[string]any{"account_id": "account-a"})["account"].(map[string]any)
	if len(denied["principals"].([]any)) != 2 || len(denied["grants"].(map[string]any)["reader"].([]any)) != 0 || len(denied["http_operations"].(map[string]any)["reader"].([]any)) != 0 {
		panic("explicit deny or unrelated principal lost")
	}
	click("Manage access")
	click("Edit access for reader")
	click("Use scoped reads")
	click("Apply permissions and stop account work")
	waitText("Account policy updated.")
	// Start a real Cua-owned task before revocation, then prove process exit.
	task := api("task.create", map[string]any{"account_id": "account-a", "description": "Observe the account permission fixture.", "expected": map[string]any{"storage": nil}})
	task = api("task.start", map[string]any{"account_id": "account-a", "task_id": task["id"]})
	run := task["run_id"].(string)
	api("task.action", map[string]any{"account_id": "account-a", "task_id": task["id"], "tool": "browser_navigate", "arguments": map[string]any{"url": fixture.URL}})
	before := api("capture.get", map[string]any{"account_id": "account-a", "run_id": run})
	pid := int(before["process_id"].(float64))
	if err = syscall.Kill(pid, 0); err != nil {
		panic("owned browser was not live")
	}
	click("Manage access")
	click("Edit access for reader")
	click("Use scoped reads")
	_, images, err := browser.CallMedia("get_browser_state", map[string]any{"snapshot_format": "semantic_v2", "include_screenshot": true})
	must(err)
	if len(images) == 0 {
		panic("no screenshot")
	}
	png, err := base64.StdEncoding.DecodeString(images[0].Data)
	must(err)
	must(os.WriteFile(filepath.Join(root, "outputs/account-permissions-console.png"), png, 0600))
	click("Revoke this principal")
	waitText("Account policy updated.")
	checkReader("account.get", "account-a", false)
	checkReader("account.get", "account-b", true)
	record := api("capture.get", map[string]any{"account_id": "account-a", "run_id": run})
	if record["state"] != "interrupted" || record["cleanup_error"] != nil && record["cleanup_error"] != "" {
		panic(fmt.Sprintf("owned capture cleanup: %v", record))
	}
	if syscall.Kill(pid, 0) == nil {
		panic("revoked browser still alive")
	}
	ended := api("task.get", map[string]any{"account_id": "account-a", "task_id": task["id"]})
	if ended["state"] != "canceled" && ended["state"] != "interrupted" {
		panic("revoked task still active")
	}
	report["revoked_task"] = ended
	report["revoked_capture"] = record
	report["owned_browser_exit_verified"] = true
	click("Manage access")
	click("Disconnect account")
	waitText("Account policy updated.")
	disconnected := api("account.get", map[string]any{"account_id": "account-a"})
	if disconnected["account"].(map[string]any)["state"] != "disconnected" {
		panic("disconnect failed")
	}
	click("Manage access")
	click("Reconnect account")
	waitText("Account policy updated.")
	reconnected := api("account.get", map[string]any{"account_id": "account-a"})
	if reconnected["account"].(map[string]any)["state"] != "active" {
		panic("reconnect failed")
	}
	if api("task.get", map[string]any{"account_id": "account-a", "task_id": task["id"]})["state"] != ended["state"] {
		panic("task replayed")
	}
	click("Manage access")
	click("Edit access for auditor")
	click("Close access settings")
	click("Lock console")
	find("textbox", "Access token")
	locked, _ := json.Marshal(snapshot())
	if bytes.Contains(locked, []byte("account-a")) || bytes.Contains(locked, []byte("auditor")) {
		panic("locked console retained visible policy")
	}
	report["lock_clears_policy_view"] = true

	server.Close()
	must(s.Close())
	start()
	persisted := api("account.get", map[string]any{"account_id": "account-a"})["account"].(map[string]any)
	if persisted["revision"] != reconnected["account"].(map[string]any)["revision"] || len(persisted["principals"].([]any)) != 1 || persisted["principals"].([]any)[0] != "auditor" {
		panic("permission policy lost on restart")
	}
	login(readerToken)
	waitText("account-b")
	raw, _ := json.Marshal(snapshot())
	if bytes.Contains(raw, []byte("Manage access")) || bytes.Contains(raw, []byte("account-a")) {
		panic("owner controls or revoked account leaked")
	}
	report["checks"] = []string{"scoped-read preset", "separate configured HTTP grant", "stale form rejected", "reload preserves unrelated principal", "explicit empty permissions deny reads and HTTP", "real task and Cua browser drained on revoke", "other account retained", "disconnect and reconnect without replay", "restart persistence", "reader lacks owner controls"}
	report["final_revision"] = persisted["revision"]
	report["verifier_correction"] = "Initial assertion expected completed capture after revocation; actual terminal interrupted state correctly records authority-change cancellation. Final check requires interrupted, no cleanup error and owned process exit."
	report["status"] = "passed"
	fmt.Println("Cua permission editor, stale-policy refusal, explicit deny, scoped revoke, live browser cleanup, disconnect/reconnect and restart checks passed")
}
