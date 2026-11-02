package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/android"
)

func must(ok bool, message string) {
	if !ok {
		panic(message)
	}
}
func save(path string, value any) {
	b, e := json.MarshalIndent(value, "", "  ")
	must(e == nil, "marshal")
	f, e := os.OpenFile(path+".tmp", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	must(e == nil, "open")
	_, e = f.Write(b)
	must(e == nil, "write")
	must(f.Sync() == nil, "sync")
	must(f.Close() == nil, "close")
	must(os.Rename(path+".tmp", path) == nil, "rename")
	d, e := os.Open(filepath.Dir(path))
	must(e == nil, "directory")
	must(d.Sync() == nil, "directory sync")
	d.Close()
}
func id() string {
	b := make([]byte, 16)
	_, e := rand.Read(b)
	must(e == nil, "random")
	return hex.EncodeToString(b)
}
func artifact(result map[string]any, kind string) []byte {
	a, ok := result["artifacts"].([]any)
	must(ok, "artifacts")
	for _, v := range a {
		m := v.(map[string]any)
		if m["kind"] == kind {
			b, e := base64.StdEncoding.DecodeString(m["data"].(string))
			must(e == nil, "artifact base64")
			return b
		}
	}
	panic("artifact absent")
}
func nodes(data []byte) []map[string]string {
	decoder := xml.NewDecoder(strings.NewReader(string(data)))
	out := []map[string]string{}
	for {
		tok, e := decoder.Token()
		if e == io.EOF {
			return out
		}
		must(e == nil, "XML")
		if start, ok := tok.(xml.StartElement); ok && start.Name.Local == "node" {
			a := map[string]string{}
			for _, attr := range start.Attr {
				a[attr.Name.Local] = attr.Value
			}
			out = append(out, a)
		}
	}
}
func main() {
	must(len(os.Args) == 4, "config, output directory, mode required")
	cfg, e := android.LoadRemoteHostConfig(os.Args[1])
	must(e == nil, "config")
	root := os.Args[2]
	must(os.MkdirAll(root, 0700) == nil, "mkdir")
	mode := os.Args[3]
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	start := func(label string) *android.RemoteControl {
		c, e := android.StartRemoteControl(ctx, cfg, "phone", id(), func(o android.RemoteOwnership) error {
			save(filepath.Join(root, label+"-ownership.json"), o)
			return nil
		})
		must(e == nil, fmt.Sprint("attach: ", e))
		return c
	}
	act := func(c *android.RemoteControl, tool string, args map[string]any) map[string]any {
		r, e := c.Call(ctx, tool, args)
		must(e == nil, fmt.Sprint("operation: ", e))
		return r
	}
	checks := map[string]bool{}
	if mode == "hold" {
		c := start("held")
		act(c, "android_battery", nil)
		save(filepath.Join(root, "held-binding.json"), c.Binding)
		fmt.Println(`{"ready":true}`)
		io.Copy(io.Discard, os.Stdin)
		must(c.Close() == nil, "held close")
		return
	}
	if mode == "recover" {
		b, e := os.ReadFile(filepath.Join(root, "held-ownership.json"))
		must(e == nil, "ownership")
		var owned android.RemoteOwnership
		must(json.Unmarshal(b, &owned) == nil, "decode ownership")
		_, e = android.StartRemoteControl(ctx, cfg, "phone", id(), func(android.RemoteOwnership) error { return nil })
		must(e != nil && strings.Contains(e.Error(), "prior_device_outcome_unresolved"), "orphan fence")
		checks["new_remote_attachment_refused_after_coordinator_death"] = true
		guard, e := android.VerifyRemoteControlCleanup(ctx, cfg, owned)
		must(e == nil, fmt.Sprint("cleanup proof: ", e))
		_, e = android.StartRemoteControl(ctx, cfg, "phone", id(), func(android.RemoteOwnership) error { return nil })
		must(e != nil && strings.Contains(e.Error(), "device_busy"), "proof must hold lease")
		checks["cleanup_proof_holds_remote_device_lease"] = true
		must(guard.Close() == nil, "abort cleanup")
		_, e = android.StartRemoteControl(ctx, cfg, "phone", id(), func(android.RemoteOwnership) error { return nil })
		must(e != nil && strings.Contains(e.Error(), "prior_device_outcome_unresolved"), "EOF cannot commit cleanup")
		checks["abandoned_cleanup_retains_fence"] = true
		guard, e = android.VerifyRemoteControlCleanup(ctx, cfg, owned)
		must(e == nil, "second proof")
		save(filepath.Join(root, "cleanup-receipt.json"), guard.Binding)
		must(guard.Commit(ctx) == nil, "commit")
		must(guard.Close() == nil, "guard close")
		checks["durable_receipt_before_explicit_cleanup_commit"] = true
		c := start("recovered")
		act(c, "android_battery", nil)
		must(c.Close() == nil, "recovered close")
		checks["fresh_work_after_owner_reconciliation_without_replay"] = true
	} else {
		must(mode == "normal", "mode")
		c := start("initial")
		save(filepath.Join(root, "initial-binding.json"), c.Binding)
		observe := func() map[string]any {
			r := act(c, "android_snapshot", nil)
			must(r["interaction_available"] == true, "Settings unavailable")
			return r
		}
		first := observe()
		save(filepath.Join(root, "first-snapshot.json"), first)
		var ref string
		for _, node := range nodes(artifact(first, "android.ui")) {
			if node["text"] == "Battery" && node["workflow-ref"] != "" {
				must(ref == "", "ambiguous Battery entry")
				ref = node["workflow-ref"]
			}
		}
		must(ref != "", "Battery entry unavailable")
		act(c, "android_tap", map[string]any{"snapshot_id": first["snapshot_id"], "ref": ref})
		checks["real_cua_snapshot_bound_battery_navigation_over_ssh"] = true
		var after map[string]any
		seen := false
		level := -1
		pattern := regexp.MustCompile(`^\s*([0-9]{1,3})\s*%\s*$`)
		for attempt := 0; attempt < 3; attempt++ {
			time.Sleep(2 * time.Second)
			after = observe()
			seen = false
			level = -1
			for _, node := range nodes(artifact(after, "android.ui")) {
				if node["text"] == "Battery usage" {
					seen = true
				}
				if match := pattern.FindStringSubmatch(node["text"]); len(match) > 0 {
					n, _ := strconv.Atoi(match[1])
					must(level == -1 || level == n, "ambiguous percentage")
					level = n
				}
			}
			if seen && level >= 0 {
				break
			}
		}
		must(seen && level >= 0 && level <= 100, "Battery UI result unavailable")
		save(filepath.Join(root, "battery-snapshot.json"), after)
		battery := act(c, "android_battery", nil)
		save(filepath.Join(root, "battery-read.json"), battery)
		var values map[string]any
		must(json.Unmarshal(artifact(battery, "android.battery"), &values) == nil, "battery diagnostic")
		must(values["level"] == float64(level), "UI and service mismatch")
		checks["protected_ui_matches_fixed_battery_read"] = true
		boot := c.Binding["boot_id"]
		must(c.Close() == nil, "explicit release")
		checks["explicit_acknowledged_release"] = true
		c = start("reattached")
		must(c.Binding["boot_id"] == boot, "boot changed")
		act(c, "android_battery", nil)
		must(c.Close() == nil, "reattached release")
		checks["same_boot_reattachment"] = true
	}
	save(filepath.Join(root, mode+"-checks.json"), checks)
	json.NewEncoder(os.Stdout).Encode(map[string]any{"status": "passed", "mode": mode, "checks": checks})
}
