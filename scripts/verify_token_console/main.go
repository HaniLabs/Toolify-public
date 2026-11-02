// The managed token is typed only into a separate direct Cua session, never
// into product capture/evidence. The verifier prints no credentials.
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

func must(e error) {
	if e != nil {
		panic(e)
	}
}
func main() {
	root, e := os.Getwd()
	must(e)
	raw, e := os.ReadFile(os.Args[1])
	must(e)
	var config struct {
		URL       string `json:"url"`
		State     string `json:"state"`
		TokenFile string `json:"token_file"`
		TokenID   string `json:"token_id"`
		Account   string `json:"account"`
	}
	must(json.Unmarshal(raw, &config))
	token, e := os.ReadFile(config.TokenFile)
	must(e)
	owner, e := os.ReadFile(filepath.Join(config.State, "owner.token"))
	must(e)
	b, e := cua.PrepareConfigured(context.Background(), filepath.Join(root, "work/venv/bin/cua-driver"), "token-console-"+evidence.ID(), "", &cua.BrowserSettings{Viewport: &cua.ViewportSettings{Width: 1200, Height: 800, DeviceScaleFactor: 1}})
	must(e)
	defer func() { must(b.Close()) }()
	call := func(name string, args map[string]any) map[string]any { v, e := b.Call(name, args); must(e); return v }
	find := func(role, label string) string {
		for i := 0; i < 40; i++ {
			v := call("get_browser_state", map[string]any{"snapshot_format": "semantic_v2", "query": label})
			for _, raw := range v["refs"].([]any) {
				n := raw.(map[string]any)
				if n["role"] == role && strings.Contains(n["name"].(string), label) {
					return n["ref"].(string)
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
	find("button", config.Account)
	snapshot := call("get_browser_state", map[string]any{"snapshot_format": "semantic_v2"})
	observed, _ := json.Marshal(snapshot)
	if strings.Contains(string(observed), "Manage access") || strings.Contains(string(observed), "Add browser account") {
		panic("managed token exposed owner controls")
	}
	_, images, e := b.CallMedia("get_browser_state", map[string]any{"snapshot_format": "semantic_v2", "include_screenshot": true})
	must(e)
	if len(images) == 0 {
		panic("no console image")
	}
	pixels, e := base64.StdEncoding.DecodeString(images[0].Data)
	must(e)
	must(os.WriteFile(filepath.Join(root, "outputs/managed-token-console.png"), pixels, 0600))
	_, e = service.Remote(context.Background(), config.URL, strings.TrimSpace(string(owner)), "principal.token.revoke", map[string]any{"token_id": config.TokenID})
	must(e)
	click("Refresh")
	find("textbox", "Access token")
	fmt.Println("Cua managed-token console login, scoped controls and lock after revocation passed")
}
