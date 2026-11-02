// Exercise the actual owner console against an empty provider. No credentials.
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
)

func main() {
	must := func(e error) {
		if e != nil {
			panic(e)
		}
	}
	root, e := os.Getwd()
	must(e)
	var config struct{ URL, State, Account, Description string }
	raw, e := os.ReadFile(os.Args[1])
	must(e)
	must(json.Unmarshal(raw, &config))
	token, e := os.ReadFile(filepath.Join(config.State, "owner.token"))
	must(e)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	b, e := cua.PrepareConfigured(ctx, filepath.Join(root, "work/venv/bin/cua-driver"), "login-console-"+evidence.ID(), "", &cua.BrowserSettings{Viewport: &cua.ViewportSettings{Width: 1200, Height: 900, DeviceScaleFactor: 1}})
	must(e)
	defer func() { must(b.Close()) }()
	call := func(tool string, args map[string]any) map[string]any { v, e := b.Call(tool, args); must(e); return v }
	find := func(role, label string) string {
		for range 40 {
			r := call("get_browser_state", map[string]any{"snapshot_format": "semantic_v2", "query": label})
			for _, item := range r["refs"].([]any) {
				ref := item.(map[string]any)
				name, _ := ref["name"].(string)
				if ref["role"] == role && strings.Contains(strings.Join(strings.Fields(name), " "), label) {
					return ref["ref"].(string)
				}
			}
			time.Sleep(100 * time.Millisecond)
		}
		panic("console control absent: " + label)
	}
	click := func(label string) { call("browser_click", map[string]any{"ref": find("button", label)}) }
	call("browser_navigate", map[string]any{"url": config.URL})
	call("browser_type", map[string]any{"ref": find("textbox", "Access token"), "text": strings.TrimSpace(string(token)), "replace": true})
	click("Connect to workspace")
	click(config.Account + " fixture-alice")
	click(config.Description)
	click("Request saved-password sign-in")
	observed := false
	for range 40 {
		snapshot := call("get_browser_state", map[string]any{"snapshot_format": "semantic_v2"})
		raw, _ = json.Marshal(snapshot)
		if strings.Contains(string(raw), "not request-ready") {
			observed = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !observed {
		panic("empty provider refusal missing from console")
	}
	_, images, e := b.CallMedia("get_browser_state", map[string]any{"snapshot_format": "semantic_v2", "include_screenshot": true})
	must(e)
	if len(images) != 1 {
		panic("console screenshot missing")
	}
	pixels, e := base64.StdEncoding.DecodeString(images[0].Data)
	must(e)
	must(os.WriteFile(filepath.Join(root, "outputs/site-login-console.png"), pixels, 0600))
	fmt.Println("Actual Cua console request and empty-provider refusal passed")
}
