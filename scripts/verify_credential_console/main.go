// The local owner token is entered into a separate direct Cua session, never
// into product evidence. Provider keys never enter this browser.
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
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
	var config struct{ URL, State, Account, Job string }
	raw, err := os.ReadFile(os.Args[1])
	must(err)
	must(json.Unmarshal(raw, &config))
	token, err := os.ReadFile(filepath.Join(config.State, "owner.token"))
	must(err)
	browser, err := cua.PrepareConfigured(context.Background(), filepath.Join(root, "work/venv/bin/cua-driver"), "bearer-console-"+evidence.ID(), "", &cua.BrowserSettings{Viewport: &cua.ViewportSettings{Width: 1200, Height: 800, DeviceScaleFactor: 1}})
	must(err)
	defer func() { must(browser.Close()) }()
	call := func(name string, args map[string]any) map[string]any {
		out, err := browser.Call(name, args)
		must(err)
		return out
	}
	find := func(role, label string) string {
		for i := 0; i < 40; i++ {
			snapshot := call("get_browser_state", map[string]any{"snapshot_format": "semantic_v2", "query": label})
			for _, raw := range snapshot["refs"].([]any) {
				ref := raw.(map[string]any)
				name := strings.Join(strings.Fields(ref["name"].(string)), " ")
				if ref["role"] == role && strings.Contains(name, label) {
					return ref["ref"].(string)
				}
			}
			time.Sleep(100 * time.Millisecond)
		}
		panic("observed control missing: " + label)
	}
	click := func(label string) { call("browser_click", map[string]any{"ref": find("button", label)}) }
	call("browser_navigate", map[string]any{"url": config.URL})
	call("browser_type", map[string]any{"ref": find("textbox", "Access token"), "text": strings.TrimSpace(string(token)), "replace": true})
	click("Connect to workspace")
	click(config.Account + " fixture-alice")
	click("Jobs")
	click("Job " + config.Job[:8])
	find("button", "Continue")
	snapshot := call("get_browser_state", map[string]any{"snapshot_format": "semantic_v2"})
	raw, _ = json.Marshal(snapshot)
	if !strings.Contains(string(raw), "private-file") || strings.Contains(string(raw), "Complete sign-in") {
		panic("bearer recovery guidance missing or browser sign-in offered")
	}
	_, images, err := browser.CallMedia("get_browser_state", map[string]any{"snapshot_format": "semantic_v2", "include_screenshot": true})
	must(err)
	if len(images) == 0 {
		panic("console screenshot unavailable")
	}
	pixels, err := base64.StdEncoding.DecodeString(images[0].Data)
	must(err)
	must(os.WriteFile(filepath.Join(root, "outputs/bearer-credential-recovery.png"), pixels, 0600))
	click("Continue")
	completed := false
	for i := 0; i < 60; i++ {
		raw, err := service.Remote(context.Background(), config.URL, strings.TrimSpace(string(token)), "job.get", map[string]any{"account_id": config.Account, "job_id": config.Job})
		must(err)
		var job struct{ State string }
		must(json.Unmarshal(raw, &job))
		if job.State == "completed" {
			completed = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !completed {
		panic("console continuation did not complete the same job")
	}
	for i := 0; i < 40; i++ {
		snapshot = call("get_browser_state", map[string]any{"snapshot_format": "semantic_v2"})
		raw, _ = json.Marshal(snapshot)
		if strings.Contains(string(raw), "Red pen") {
			fmt.Println("Cua console bearer recovery guidance, Continue and completed result passed")
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	panic("completed result not visible in console")
}
