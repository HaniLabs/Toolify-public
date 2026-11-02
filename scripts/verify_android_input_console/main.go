// Called by scripts/verify_android_input.py for the controlled native fixture.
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
	raw, err := os.ReadFile(filepath.Join(root, "work/android-input-ui-ready.json"))
	must(err)
	var ready struct {
		URL   string `json:"url"`
		State string `json:"state_directory"`
	}
	must(json.Unmarshal(raw, &ready))
	token, err := os.ReadFile(filepath.Join(ready.State, "owner.token"))
	must(err)
	b, err := cua.Prepare(context.Background(), filepath.Join(root, "work/venv/bin/cua-driver"), fmt.Sprintf("android-input-console-%d", time.Now().Unix()), "")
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
				if node["disabled"] != true && node["enabled"] != false && node["role"] == role && (name == label || (contains && strings.Contains(name, label))) {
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
	click("device", true)
	click("Enter console-text in the controlled Android fixture.", true)
	click("View Android screen", false)
	ref = find("textbox", "Fixture input", false)
	call("browser_type", map[string]any{"ref": ref, "text": "console-text", "replace": true})
	click("Type text", false)
	time.Sleep(15 * time.Second)
	click("Enter", false)
	time.Sleep(15 * time.Second)
	time.Sleep(time.Second)
	_, images, err := b.CallMedia("get_browser_state", map[string]any{"snapshot_format": "semantic_v2", "include_screenshot": true})
	must(err)
	if len(images) == 0 {
		panic("No console screenshot")
	}
	pixels, err := base64.StdEncoding.DecodeString(images[0].Data)
	must(err)
	must(os.WriteFile(filepath.Join(root, "outputs/android-input-console.png"), pixels, 0600))
	click("Continue", false)
	find("button", "Take over", false)
	must(os.WriteFile(filepath.Join(root, "work/android-input-ui-done"), []byte("Cua console text entry, Enter and resume passed\n"), 0600))
	fmt.Println("Cua console native text entry, Enter and same-task Continue passed")
}
