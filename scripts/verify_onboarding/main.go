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
	"strings"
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
	stateDir := filepath.Join(root, "work", "onboarding-"+evidence.ID())
	must(os.MkdirAll(stateDir, 0700))
	report := map[string]any{"status": "incomplete", "scope": "owner-only browser workspace creation; controlled persistent marker, not verified website authentication", "state_directory": stateDir}
	defer func() {
		raw, _ := json.MarshalIndent(report, "", "  ")
		os.WriteFile(filepath.Join(root, "outputs/account-onboarding-verification.json"), raw, 0600)
	}()
	fixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		fmt.Fprint(w, `<!doctype html><title>Account isolation fixture</title><h1>Account isolation fixture</h1><button onclick="localStorage.setItem('onboarding-marker','account-a');document.cookie='onboarding-marker=account-a; Max-Age=3600; Path=/';location.reload()">Save account marker</button><pre id="result"></pre><script>document.querySelector('#result').textContent=JSON.stringify({storage:localStorage.getItem('onboarding-marker'),persistent_marker:document.cookie.includes('onboarding-marker=account-a')})</script>`)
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
	browser, err := cua.Prepare(context.Background(), filepath.Join(root, "work/venv/bin/cua-driver"), "onboarding-console-"+evidence.ID(), "")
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
			v := snapshot()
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
	login(ownerToken)
	click("Add browser account")
	fill("Account name", "account-a")
	fill("Website origins", fixture.URL+"/invalid")
	click("Create browser account")
	waitText("invalid origin")
	if len(api("account.list", nil)["items"].([]any)) != 0 {
		panic("invalid form created account")
	}
	fill("Website origins", fixture.URL)
	click("Create browser account")
	waitText("Browser account created. Website sign-in has not been verified.")
	a := api("account.get", map[string]any{"account_id": "account-a"})
	if a["account"].(map[string]any)["expected_identity"] != "" {
		panic("setup claimed authentication")
	}
	click("Add browser account")
	fill("Account name", "account-a")
	fill("Website origins", fixture.URL)
	click("Create browser account")
	waitText("account already exists")
	fill("Account name", "account-b")
	click("Create browser account")
	waitText("Browser account created. Website sign-in has not been verified.")
	find("button", "New task")
	_, images, err := browser.CallMedia("get_browser_state", map[string]any{"snapshot_format": "semantic_v2", "include_screenshot": true})
	must(err)
	if len(images) == 0 {
		panic("no screenshot")
	}
	png, err := base64.StdEncoding.DecodeString(images[0].Data)
	must(err)
	must(os.WriteFile(filepath.Join(root, "outputs/account-onboarding-console.png"), png, 0600))
	report["ui_checks"] = []string{"empty owner workspace", "invalid origin refused without account", "owner created two accounts", "duplicate refused in form", "new account selected with task controls"}
	// Operate only service-owned fixture browsers using the public capture API.
	probe := func(account string, set bool) map[string]any {
		capture := api("capture.start", map[string]any{"account_id": account})
		run := capture["run_id"].(string)
		action := func(tool string, args map[string]any) map[string]any {
			return api("capture.action", map[string]any{"account_id": account, "run_id": run, "tool": tool, "arguments": args})
		}
		action("browser_navigate", map[string]any{"url": fixture.URL})
		observe := func() map[string]any {
			return action("get_browser_state", map[string]any{"snapshot_format": "semantic_v2"})
		}
		observed := observe()
		if set {
			ref := ""
			for _, raw := range observed["result"].(map[string]any)["refs"].([]any) {
				n := raw.(map[string]any)
				if n["role"] == "button" && n["name"] == "Save account marker" {
					ref = n["ref"].(string)
				}
			}
			if ref == "" {
				panic("fixture marker control missing")
			}
			action("browser_click", map[string]any{"ref": ref})
			observed = observe()
		}
		var marker map[string]any
		for attempt := 0; attempt < 20; attempt++ {
			for _, raw := range observed["result"].(map[string]any)["content_refs"].([]any) {
				n := raw.(map[string]any)
				name, _ := n["name"].(string)
				if n["frame"] == "main" && n["visibility"] == "in_viewport" && strings.HasPrefix(name, "{") {
					var candidate map[string]any
					if json.Unmarshal([]byte(name), &candidate) == nil {
						if _, ok := candidate["storage"]; ok {
							marker = candidate
						}
					}
				}
			}
			if marker != nil {
				break
			}
			time.Sleep(200 * time.Millisecond)
			observed = observe()
		}
		if marker == nil {
			raw, _ := json.MarshalIndent(observed, "", "  ")
			os.WriteFile(filepath.Join(root, "work/onboarding-fixture-observation.json"), raw, 0600)
			panic("visible marker outcome missing")
		}

		api("capture.stop", map[string]any{"account_id": account, "run_id": run})
		record := api("capture.get", map[string]any{"account_id": account, "run_id": run})
		if record["state"] != "completed" || record["cleanup_error"] != nil && record["cleanup_error"] != "" {
			panic("capture cleanup failed")
		}
		return map[string]any{"account": account, "capture": record, "marker": marker, "outcome_evidence": observed["evidence_ref"]}
	}
	first := probe("account-a", true)
	if first["marker"].(map[string]any)["storage"] != "account-a" || first["marker"].(map[string]any)["persistent_marker"] != true {
		panic("marker not stored")
	}
	server.Close()
	must(s.Close())
	start()
	report["service_restart"] = true
	second := probe("account-a", false)
	third := probe("account-b", false)
	if second["marker"].(map[string]any)["storage"] != "account-a" || second["marker"].(map[string]any)["persistent_marker"] != true {
		panic("named profile lost marker")
	}
	if third["marker"].(map[string]any)["storage"] != nil || third["marker"].(map[string]any)["persistent_marker"] != false {
		panic("account marker leaked")
	}
	report["profile_checks"] = []any{first, second, third}
	login(ownerToken)
	find("button", "Add browser account")
	click("Lock console")
	find("textbox", "Access token")
	login(readerToken)
	waitText("No accounts have been shared with this token.")
	raw, _ := json.Marshal(snapshot())
	if bytes.Contains(raw, []byte("Add browser account")) || bytes.Contains(raw, []byte("account-a")) {
		panic("owner controls or accounts leaked to reader")
	}
	report["reader_controls_hidden"] = true
	login(ownerToken)
	find("button", "Add browser account")
	call("browser_navigate", map[string]any{"url": server.URL})
	find("textbox", "Access token")
	report["reload_locked"] = true
	report["verifier_correction"] = "Two initial attempts could not match the fixture outcome because a cookie-named field was correctly redacted and JSON key order changed. The fixture now reports a non-sensitive presence boolean, parsed by field name; product redaction is unchanged."
	report["status"] = "passed"
	fmt.Println("Cua console setup, invalid/duplicate refusal, account profile persistence and isolation, reader scope and reload lock passed")
}
