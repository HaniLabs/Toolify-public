// Run alongside scripts/verify_macos_tasks.py.
// Cua Driver owns every UI action. The owner token is read privately and never
// copied into the product evidence journal or printed in this verifier.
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
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}
func main() {
	root, err := os.Getwd()
	must(err)
	raw, err := os.ReadFile(filepath.Join(root, "work/macos-task-ui-ready.json"))
	must(err)
	var ready struct {
		URL   string `json:"url"`
		State string `json:"state_directory"`
		Value string `json:"value"`
	}
	must(json.Unmarshal(raw, &ready))
	token, err := os.ReadFile(filepath.Join(ready.State, "owner.token"))
	must(err)
	b, err := cua.Prepare(context.Background(), filepath.Join(root, "work/venv/bin/cua-driver"), fmt.Sprintf("macos-console-%d", time.Now().Unix()), "")
	must(err)
	defer func() { must(b.Close()) }()
	call := func(name string, args map[string]any) map[string]any { r, e := b.Call(name, args); must(e); return r }
	state := func() map[string]any {
		return call("get_browser_state", map[string]any{"snapshot_format": "semantic_v2"})
	}
	find := func(role, label string, contains bool) string {
		for attempt := 0; attempt < 60; attempt++ {
			r := state()
			refs, _ := r["refs"].([]any)
			for _, v := range refs {
				node := v.(map[string]any)
				name, _ := node["name"].(string)
				if node["role"] == role && (name == label || (contains && strings.Contains(name, label))) {
					return node["ref"].(string)
				}
			}
			time.Sleep(time.Second)
		}
		panic("Observed control unavailable: " + label)
	}
	click := func(label string, contains bool) {
		ref := find("button", label, contains)
		call("browser_click", map[string]any{"ref": ref})
	}
	call("browser_navigate", map[string]any{"url": ready.URL})
	ref := find("textbox", "Access token", false)
	call("browser_type", map[string]any{"ref": ref, "text": strings.TrimSpace(string(token)), "replace": true})
	click("Connect to workspace", false)
	click("native", true)
	click("Search the native catalog for the requested value.", true)
	click("View macOS desktop", false)
	ref = find("textbox", "Search products", false)
	call("browser_type", map[string]any{"ref": ref, "text": ready.Value, "replace": true})
	click("Set Search products", false)
	// This next observation must show the freshly rendered native buttons after
	// the operator edit and automatic re-observation have settled.
	find("button", "Set Search products", false)
	click("Lookup", false)
	find("button", "Set Search products", false)
	time.Sleep(time.Second)
	_, images, err := b.CallMedia("get_browser_state", map[string]any{"snapshot_format": "semantic_v2", "include_screenshot": true})
	must(err)
	if len(images) == 0 {
		panic("No console screenshot")
	}
	pixels, err := base64.StdEncoding.DecodeString(images[0].Data)
	must(err)
	must(os.WriteFile(filepath.Join(root, "outputs/macos-task-console.png"), pixels, 0600))
	click("Continue", false)
	find("button", "Take over", false)
	must(os.WriteFile(filepath.Join(root, "work/macos-task-ui-done"), []byte("Cua console takeover and resume passed\n"), 0600))
	fmt.Println("Cua console native observation, text edit and same-task Continue passed")
}
