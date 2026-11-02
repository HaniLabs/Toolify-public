// Runtime verifier for the internal Spaces-owned browser adapter, not a public service route.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/collector"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/cua"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}
func main() {
	var cfg cua.SpacesBrowserConfig
	data, err := os.ReadFile(os.Args[1])
	must(err)
	must(json.Unmarshal(data, &cfg))
	output := os.Args[2]
	checks := map[string]bool{}
	report := map[string]any{"scope": "Internal local Spaces browser transport, Cua interaction, CDP capture, profile persistence and failed-checkpoint cleanup. Public product routing and Keyvault login are not integrated.", "checks": checks}
	defer func() {
		if recovered := recover(); recovered != nil {
			report["failure"] = fmt.Sprint(recovered)
			report["status"] = "failed"
			b, _ := json.MarshalIndent(report, "", "  ")
			os.WriteFile(output, b, 0600)
			panic(recovered)
		}
	}()
	fixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api" {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"value":"spaces-local-result"}`)
			return
		}
		fmt.Fprint(w, `<title>Spaces workflow fixture</title><label>Note<input id="note"></label><button id="save">Save</button><button id="load">Load</button><pre id="result"></pre><p id="persisted"></p><script>persisted.textContent='Stored: '+(localStorage.getItem('note')||'empty');save.onclick=()=>{localStorage.setItem('note',note.value);persisted.textContent='Stored: '+note.value};load.onclick=async()=>result.textContent=JSON.stringify(await(await fetch('/api')).json())</script>`)
	}))
	defer fixture.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	var owned cua.SpacesBrowserOwnership
	record := func(cp cua.SpacesBrowserOwnership) error {
		owned = cp
		b, _ := json.Marshal(cp)
		return os.WriteFile(filepath.Join(cfg.Root, "ownership.json"), b, 0600)
	}
	prepare := func(session, profile string) *cua.Browser {
		b, e := cua.PrepareSpacesTracked(ctx, cfg, session, profile, nil, record)
		must(e)
		return b
	}
	snap := func(b *cua.Browser) map[string]any {
		v, e := b.Call("get_browser_state", map[string]any{"snapshot_format": "semantic_v2"})
		must(e)
		return v
	}
	ref := func(s map[string]any, role, name string) string {
		for _, v := range s["refs"].([]any) {
			r := v.(map[string]any)
			if r["role"] == role && r["name"] == name {
				return r["ref"].(string)
			}
		}
		panic("missing fixture control " + name)
	}
	visible := func(s map[string]any, name string) bool {
		for _, v := range s["content_refs"].([]any) {
			if v.(map[string]any)["name"] == name {
				return true
			}
		}
		return false
	}
	act := func(b *cua.Browser, tool string, args map[string]any) {
		if runtime.GOOS == "linux" && tool == "browser_click" {
			args["input_route"] = "dom_event"
		}
		_, e := b.Call(tool, args)
		must(e)
	}
	closeBrowser := func(b *cua.Browser) {
		must(b.Close())
		if b.Shutdown == nil || !b.Shutdown.GracefulExit || b.Shutdown.Fallback {
			panic("graceful profile shutdown missing")
		}
		_, e := cua.VerifySpacesBrowserCleanup(ctx, &owned)
		must(e)
	}
	b := prepare("workflow-spaces-main", "account-a")
	defer b.Close()
	if _, e := cua.VerifySpacesBrowserCleanup(ctx, &owned); e == nil {
		panic("live controller cleared")
	}
	checks["live_controller_fenced"] = true
	store, e := evidence.New(filepath.Join(cfg.Root, "evidence"))
	must(e)
	observer := &collector.CDP{Endpoint: b.CDPEndpoint, Scope: collector.Scope{RunID: "spaces", AccountID: "a", EnvironmentID: "browser", ProcessID: b.PID}, Store: store, Modules: []string{"cdp-network"}, Origins: []string{fixture.URL}}
	must(observer.Start(ctx))
	defer observer.Stop()
	act(b, "browser_navigate", map[string]any{"url": fixture.URL})
	act(b, "browser_type", map[string]any{"ref": ref(snap(b), "textbox", "Note"), "text": "account-a-note", "replace": true})
	if runtime.GOOS == "linux" {
		_, refused := b.Call("browser_click", map[string]any{"ref": ref(snap(b), "button", "Save"), "input_route": "trusted"})
		if refused == nil || !strings.Contains(refused.Error(), "browser_input_trust_unavailable") || !visible(snap(b), "Stored: empty") {
			panic("trusted-input refusal or no-delivery check failed")
		}
		checks["linux_trusted_background_refusal_preserved"] = true
		report["linux_click_route"] = "explicit Cua dom_event for controlled fixture; no automatic fallback or trusted-input claim"
	}
	act(b, "browser_click", map[string]any{"ref": ref(snap(b), "button", "Save")})
	if !visible(snap(b), "Stored: account-a-note") {
		panic("note not stored")
	}
	checks["real_cua_form_interaction"] = true
	observer.BeginAction("load")
	act(b, "browser_click", map[string]any{"ref": ref(snap(b), "button", "Load")})
	matched := false
	for i := 0; i < 30; i++ {
		if visible(snap(b), `{"value":"spaces-local-result"}`) {
			matched = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !matched {
		panic("fresh outcome absent")
	}
	coverage, e := observer.Stop()
	must(e)
	rows, readErr := store.Search("a", evidence.Query{Kind: "Network.body"})
	must(readErr)
	if len(rows) == 0 {
		panic("CDP body not captured")
	}
	checks["real_cdp_network_capture_and_ui_outcome"] = true
	report["coverage"] = coverage
	// Caller binding overrides are ignored by the same Browser wrapper used by the service.
	result, e := b.Call("get_browser_state", map[string]any{"session": "foreign", "target_id": "foreign", "tab_id": "foreign", "snapshot_format": "semantic_v2"})
	must(e)
	if !visible(result, `{"value":"spaces-local-result"}`) {
		panic("binding changed")
	}
	checks["binding_overrides_cannot_redirect"] = true
	_, e = cua.PrepareSpacesTracked(ctx, cfg, "duplicate", "account-a", nil, record)
	if e == nil {
		panic("duplicate profile lease accepted")
	}
	checks["named_profile_exclusive_lease"] = true
	closeBrowser(b)
	checks["owned_runtime_and_browser_cleanup"] = true
	for _, account := range []string{"account-a", "account-b", "account-a"} {
		b = prepare("reopen-"+account+fmt.Sprint(time.Now().UnixNano()), account)
		act(b, "browser_navigate", map[string]any{"url": fixture.URL})
		expected := "Stored: account-a-note"
		if account == "account-b" {
			expected = "Stored: empty"
		}
		if !visible(snap(b), expected) {
			panic("profile isolation or persistence failed")
		}
		closeBrowser(b)
	}
	checks["named_profile_persistence_and_isolation"] = true
	for _, phase := range []string{"runtime-started", "client-started", "dispatch-enabled", "browser-owned"} {
		var last cua.SpacesBrowserOwnership
		_, e := cua.PrepareSpacesTracked(ctx, cfg, "fault-"+phase, "", nil, func(cp cua.SpacesBrowserOwnership) error {
			last = cp
			if cp.Phase == phase {
				return errors.New("intentional checkpoint refusal")
			}
			return nil
		})
		if e == nil {
			panic("checkpoint refusal ignored")
		}
		_, proofErr := cua.VerifySpacesBrowserCleanup(ctx, &last)
		must(proofErr)
		checks["checkpoint_refusal_cleanup_"+phase] = true
	}
	report["status"] = "passed"
	data, err = json.MarshalIndent(report, "", "  ")
	must(err)
	must(os.WriteFile(output, data, 0600))
	fmt.Printf("Spaces adapter: %d checks passed\n", len(checks))
}
