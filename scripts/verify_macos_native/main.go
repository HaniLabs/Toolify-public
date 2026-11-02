// Controlled native adapter verifier; public macOS product policy is not implied.
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/cua"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/nativebroker"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

func save(path string, v any) error {
	b, e := json.MarshalIndent(v, "", "  ")
	if e != nil {
		return e
	}
	return os.WriteFile(path, append(b, '\n'), 0600)
}
func same(a, b []byte) bool {
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	a, _ = json.Marshal(x)
	b, _ = json.Marshal(y)
	return bytes.Equal(a, b)
}
func run() (report map[string]any, err error) {
	root, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	directory := filepath.Join(root, "work", "mac-native-"+evidence.ID())
	if err = os.MkdirAll(directory, 0700); err != nil {
		return nil, err
	}
	report = map[string]any{"timestamp": time.Now().UTC(), "state_directory": directory, "controlled_fixture": true, "public_product_integration": false, "checks": map[string]bool{}}
	checks := report["checks"].(map[string]bool)
	socket := filepath.Join(os.Getenv("HOME"), "Library/Caches/cua-driver/cua-driver.sock")
	binary := filepath.Join(root, "work/venv/bin/cua-driver")
	target := cua.NativeTarget{BundleID: "org.workflow.NativeFixture", WindowTitle: "Workflow Native Catalog"}
	checkpoint := func(o cua.NativeOwnership) error {
		return save(filepath.Join(directory, o.Session+"-ownership.json"), o)
	}
	desktop, err := cua.StartNative(ctx, binary, socket, "workflow-native-"+evidence.ID(), target, checkpoint)
	if err != nil {
		return report, err
	}
	defer func() { err = errors.Join(err, desktop.Close()) }()
	report["binding"] = desktop.Binding
	if other, e := cua.StartNative(ctx, binary, socket, "workflow-native-"+evidence.ID(), target, checkpoint); e == nil {
		other.Close()
		return report, errors.New("desktop lease bypass")
	}
	checks["exclusive_desktop_lease"] = true
	store, err := evidence.New(filepath.Join(directory, "evidence"))
	if err != nil {
		return report, err
	}
	run := evidence.ID()
	report["run_id"] = run
	emit := func(kind, action string, public map[string]any, raw []byte) (string, error) {
		links := []evidence.Link{}
		if action != "" {
			links = append(links, evidence.Link{ActionID: action, Status: "observed", Basis: "coordinator-issued Cua call; no native API causality claim"})
		}
		ev, e := store.Append(evidence.Event{RunID: run, AccountID: "fixture", EnvironmentID: "mac-native", Kind: kind, ProcessID: desktop.Binding.PID, TargetID: strconv.Itoa(desktop.Binding.WindowID), TargetType: "macos-window", Clock: evidence.Clock{Source: "host-wall", Normalized: time.Now().UTC(), UncertaintyMS: -1, Basis: "receipt of Cua response; capture is not atomic with app state"}, Links: links, Data: public}, raw)
		return run + "/" + ev.ID, e
	}
	observe := func(callCtx context.Context) (cua.NativeSnapshot, string, error) {
		action := evidence.ID()
		if _, e := emit("action.start", action, map[string]any{"tool": "get_window_state"}, nil); e != nil {
			return cua.NativeSnapshot{}, "", e
		}
		snap, images, e := desktop.Observe(callCtx)
		if e != nil {
			return snap, "", e
		}
		raw, _ := json.Marshal(snap)
		ref, e := emit("desktop.ui", action, map[string]any{"snapshot_id": snap.ID, "nodes": len(snap.Nodes), "truncated": snap.Truncated, "elements_complete": snap.Complete, "redaction": "UI labels and values protected"}, raw)
		if e != nil {
			return snap, "", e
		}
		for _, image := range images {
			pixels, e := base64.StdEncoding.DecodeString(image.Data)
			if e != nil {
				return snap, "", e
			}
			if _, e = emit("screenshot", action, map[string]any{"mime": image.MimeType, "bytes": len(pixels)}, pixels); e != nil {
				return snap, "", e
			}
			if e = os.WriteFile(filepath.Join(root, "outputs/macos-native-latest.png"), pixels, 0600); e != nil {
				return snap, "", e
			}
		}
		_, e = emit("action.end", action, map[string]any{"tool": "get_window_state", "succeeded": true, "artifact": ref}, nil)
		return snap, ref, e
	}
	control := func(callCtx context.Context, name, verb, value string) error {
		snap, _, e := observe(callCtx)
		if e != nil {
			return e
		}
		token := ""
		count := 0
		for _, n := range snap.Nodes {
			if n.Label == name {
				token = n.Token
				count++
			}
		}
		if count != 1 {
			return errors.New("ambiguous native control")
		}
		raw, _ := json.Marshal(map[string]string{"snapshot_id": snap.ID, "token": token, "action": verb, "value": value})
		action := evidence.ID()
		if _, e = emit("action.start", action, map[string]any{"tool": verb, "redaction": "native action arguments protected"}, raw); e != nil {
			return e
		}
		receipt, actErr := desktop.Act(callCtx, snap.ID, token, verb, value)
		e = actErr
		_, writeErr := emit("action.end", action, map[string]any{"tool": verb, "dispatched": receipt.Dispatched, "effect": receipt.Effect, "outcome_verified": receipt.OutcomeVerified, "transport_ok": e == nil}, nil)
		return errors.Join(e, writeErr)
	}
	lookup := func(callCtx context.Context, query string) (json.RawMessage, string, error) {
		if e := control(callCtx, "Search products", "set_value", query); e != nil {
			return nil, "", e
		}
		if e := control(callCtx, "Lookup", "press", ""); e != nil {
			return nil, "", e
		}
		for i := 0; i < 5; i++ {
			snap, ref, e := observe(callCtx)
			if e != nil {
				return nil, "", e
			}
			for _, n := range snap.Nodes {
				if n.Label == "Result" && n.Role == "AXStaticText" {
					text, _ := n.Value.(string)
					var value struct {
						Query string `json:"query"`
					}
					if json.Unmarshal([]byte(text), &value) == nil && value.Query == query {
						return json.RawMessage(text), ref, nil
					}
				}
			}
		}
		return nil, "", errors.New("native result not established")
	}
	initial, ref, err := lookup(ctx, "blue")
	if err != nil {
		return report, err
	}
	snap, _, err := observe(ctx)
	if err != nil {
		return report, err
	}
	if err = save(filepath.Join(root, "outputs/macos-native-discovery.json"), map[string]any{"binding": desktop.Binding, "snapshot": snap, "result": initial, "evidence_ref": ref}); err != nil {
		return report, err
	}
	checks["native_tree_and_window_pixels"] = true
	for _, n := range snap.Nodes {
		if strings.HasPrefix(n.Role, "AXMenuBar") {
			return report, errors.New("global menu leaked into bound tree")
		}
	}
	checks["global_menu_refs_excluded"] = true
	old := snap
	_, _, err = observe(ctx)
	if err != nil {
		return report, err
	}
	if _, e := desktop.Act(ctx, old.ID, old.Nodes[1].Token, "set_value", "must not apply"); e == nil {
		return report, errors.New("stale element admitted")
	}
	checks["stale_element_refused"] = true
	fmt.Println("Native discovery saved; waiting for agent-authored examples/macos/workflow.go")
	sourcePath := filepath.Join(root, "examples/macos/workflow.go")
	deadline := time.Now().Add(3 * time.Minute)
	for {
		if _, e := os.Stat(sourcePath); e == nil {
			break
		}
		if time.Now().After(deadline) {
			return report, errors.New("agent source not supplied")
		}
		time.Sleep(200 * time.Millisecond)
	}
	source, err := os.ReadFile(sourcePath)
	if err != nil {
		return report, err
	}
	manager := workflow.Manager{Root: filepath.Join(directory, "workflows"), Go: filepath.Join(root, "work/tools/go/bin/go")}
	version, err := manager.Create(workflow.Spec{Name: "mac-native-catalog", AccountID: "fixture", Mode: "interactive", Transport: "cua", ReadOnly: true, TimeoutSeconds: 60, Operations: []string{"macos.catalog.lookup"}, Evidence: []string{ref}, Source: string(source)})
	if err != nil {
		return report, err
	}
	version, err = manager.Build(ctx, version.ID)
	if err != nil {
		return report, err
	}
	report["version_id"] = version.ID
	refs := []string{}
	op := nativebroker.Operation{ID: "macos.catalog.lookup", ReadOnly: true, MaxCalls: 1, Handle: func(callCtx context.Context, args json.RawMessage) (json.RawMessage, error) {
		var input map[string]json.RawMessage
		var query *string
		if json.Unmarshal(args, &input) != nil || len(input) != 1 || json.Unmarshal(input["query"], &query) != nil || query == nil || len(*query) > 200 {
			return nil, errors.New("one bounded query string required")
		}
		actual, ref, e := lookup(callCtx, *query)
		if e == nil {
			refs = append(refs, ref)
		}
		return actual, e
	}}
	comparisons := []workflow.Validation{}
	for _, q := range []string{"red", "absent", "blue"} {
		expected, ref, e := lookup(ctx, q)
		if e != nil {
			return report, e
		}
		input, _ := json.Marshal(map[string]string{"query": q})
		refs = nil
		result, e := manager.RunInteractive(ctx, version.ID, input, true, []nativebroker.Operation{op})
		if e != nil || !same(expected, result.Output) || result.Interactive == nil || result.Interactive.Calls["macos.catalog.lookup"] != 1 {
			return report, errors.Join(errors.New("native Go differs from independent Cua result"), e)
		}
		test := workflow.Validation{Input: input, Expected: expected, Actual: result.Output, OutcomeEvidence: ref, Interactive: result.Interactive, InteractiveEvidence: append([]string{ref}, refs...), Execution: result.Execution, At: time.Now().UTC(), Match: true}
		version, e = manager.RecordValidation(version.ID, test)
		if e != nil {
			return report, e
		}
		comparisons = append(comparisons, test)
	}
	report["comparisons"] = comparisons
	checks["three_fresh_native_go_comparisons"] = version.Validated
	expected, ref, err := lookup(ctx, "notebook")
	if err != nil {
		return report, err
	}
	refs = nil
	result, err := manager.RunInteractive(ctx, version.ID, []byte(`{"query":"notebook"}`), false, []nativebroker.Operation{op})
	if err != nil || !same(expected, result.Output) {
		return report, errors.Join(errors.New("held-out native run mismatch"), err)
	}
	report["routine_result"] = result
	report["routine_ui_ref"] = ref
	checks["held_out_saved_go_execution"] = true
	events, readErr := store.Search("fixture", evidence.Query{RunID: run, Limit: 200})
	if readErr != nil {
		return report, readErr
	}
	raw, _ := json.Marshal(events)
	if strings.Contains(string(raw), "total_stock") || strings.Contains(string(raw), "Search products") {
		return report, errors.New("native UI value leaked in ordinary journal")
	}
	checks["ordinary_evidence_redacted"] = true
	uiRows, readErr := store.Search("fixture", evidence.Query{RunID: run, Kind: "desktop.ui", Limit: 1})
	if readErr != nil {
		return report, readErr
	}
	ui := uiRows[0]
	if _, e := store.Raw("foreign", run, ui.Artifact); e == nil {
		return report, errors.New("foreign raw artifact admitted")
	}
	checks["artifact_account_isolation"] = true
	binding := desktop.Binding
	if err = desktop.Close(); err != nil {
		return report, err
	}
	checks["session_and_proxy_drain"] = true
	wrong := target
	wrong.WindowTitle = "Not the configured window"
	if other, e := cua.StartNative(ctx, binary, socket, "workflow-native-"+evidence.ID(), wrong, checkpoint); e == nil {
		other.Close()
		return report, errors.New("different window admitted")
	}
	checks["wrong_window_refused"] = true
	again, err := cua.StartNative(ctx, binary, socket, "workflow-native-"+evidence.ID(), target, checkpoint)
	if err != nil {
		return report, err
	}
	if again.Binding != binding {
		again.Close()
		return report, errors.New("app identity changed after release")
	}
	restored, _, err := again.Observe(ctx)
	if err != nil {
		again.Close()
		return report, err
	}
	matched := false
	for _, node := range restored.Nodes {
		if node.Label == "Result" {
			text, _ := node.Value.(string)
			matched = same([]byte(text), expected)
		}
	}
	if err = again.Close(); err != nil {
		return report, err
	}
	if !matched {
		return report, errors.New("native app state lost after release")
	}
	checks["same_app_state_after_reattach"] = true
	report["all_checks_passed"] = true
	return report, nil
}
func main() {
	report, err := run()
	if report == nil {
		report = map[string]any{}
	}
	if err != nil {
		report["error"] = err.Error()
		report["all_checks_passed"] = false
	}
	save("outputs/macos-native-checks.json", report)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("Native macOS adapter and saved Go verified; public integration remains pending.")
}
