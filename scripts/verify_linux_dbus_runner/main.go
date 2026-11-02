// This is a controlled adapter feasibility verifier, not public product policy.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/collector"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/nativebroker"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/spaces"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

func save(path string, v any) error {
	raw, e := json.MarshalIndent(v, "", "  ")
	if e != nil {
		return e
	}
	return os.WriteFile(path, append(raw, '\n'), 0600)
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

func configuredTarget() (spaces.Target, error) {
	name := os.Getenv("WORKFLOW_TEST_SPACE")
	if name == "" {
		return spaces.Target{}, errors.New("WORKFLOW_TEST_SPACE must name the configured Linux Space")
	}
	return spaces.Target{Name: name, WindowTitle: "Workflow D-Bus Catalog"}, nil
}

func run() (report map[string]any, err error) {
	root, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	directory := filepath.Join(root, "work", "dbus-go-"+evidence.ID())
	if err = os.MkdirAll(directory, 0700); err != nil {
		return nil, err
	}
	report = map[string]any{"state_directory": directory, "controlled_fixture": true, "public_product_integration": false, "checks": map[string]bool{}}
	checks := report["checks"].(map[string]bool)
	cfg := spaces.Config{Binary: filepath.Join(root, "work/cua-cli/bin/cua"), Home: filepath.Join(root, "work/cua-spaces"), StateDir: filepath.Join(root, "work/cua-spaces/sandboxes")}
	target, err := configuredTarget()
	if err != nil {
		return report, err
	}
	var owned *spaces.Ownership
	checkpoint := func(o *spaces.Ownership) error {
		if owned == nil {
			owned = o
		} else {
			owned.Observers = append(owned.Observers, spaces.ObserverOwnership{PID: o.PID, Identity: o.Identity, ProcessGroup: o.ProcessGroup})
		}
		return save(filepath.Join(directory, "ownership.json"), owned)
	}
	desktop, err := spaces.StartTracked(ctx, cfg, target, checkpoint)
	if err != nil {
		return report, err
	}
	defer func() { err = errors.Join(err, desktop.Close()) }()
	store, err := evidence.New(filepath.Join(directory, "evidence"))
	if err != nil {
		return report, err
	}
	run := evidence.ID()
	scope := collector.Scope{RunID: run, AccountID: "fixture", EnvironmentID: "linux-catalog", ProcessID: desktop.Binding.ProcessID}
	observer := &collector.LinuxDBus{Store: store, Scope: scope, Config: cfg, Target: target, Binding: desktop.Binding, OnOwnership: checkpoint}
	if err = observer.Start(ctx); err != nil {
		return report, err
	}
	defer func() { coverage, e := observer.Stop(); report["coverage"] = coverage; err = errors.Join(err, e) }()
	report["binding"] = desktop.Binding
	report["run_id"] = run
	observe := func() (spaces.Snapshot, string, error) {
		snap, _, e := desktop.Observe(ctx)
		if e != nil {
			return snap, "", e
		}
		raw, _ := json.Marshal(snap)
		ev, e := store.Append(evidence.Event{RunID: run, AccountID: "fixture", EnvironmentID: "linux-catalog", Kind: "desktop.ui", ProcessID: desktop.Binding.ProcessID, SessionID: desktop.Binding.BootID, TargetID: desktop.Binding.WindowID, Data: map[string]any{"snapshot_id": snap.ID, "source": "controlled verifier Cua observation", "process_start": desktop.Binding.ProcessStart}}, raw)
		return snap, run + "/" + ev.ID, e
	}
	control := func(name, action, value string) error {
		snap, _, e := observe()
		if e != nil {
			return e
		}
		id := ""
		count := 0
		for _, n := range snap.Nodes {
			if n.Name == name {
				id = n.ID
				count++
			}
		}
		if count != 1 {
			return fmt.Errorf("ambiguous control %s", name)
		}
		return desktop.Act(ctx, snap.ID, id, action, value)
	}
	ui := func(query string) (json.RawMessage, string, error) {
		if e := control("Search products", "set_value", query); e != nil {
			return nil, "", e
		}
		if e := control("Lookup", "press", ""); e != nil {
			return nil, "", e
		}
		for i := 0; i < 20; i++ {
			snap, ref, e := observe()
			if e != nil {
				return nil, "", e
			}
			for _, n := range snap.Nodes {
				if n.Name == "Result" && n.Role == "text_field" {
					var value struct {
						Query string `json:"query"`
					}
					if json.Unmarshal([]byte(n.Value), &value) == nil && value.Query == query {
						return json.RawMessage(n.Value), ref, nil
					}
				}
			}
			time.Sleep(100 * time.Millisecond)
		}
		return nil, "", errors.New("visible result unavailable")
	}
	discovery, uiRef, err := ui("blue")
	if err != nil {
		return report, err
	}
	var evidenceRefs []string
	var observedCall map[string]any
	for i := 0; i < 50; i++ {
		rows, readErr := store.Search("fixture", evidence.Query{RunID: run, Kind: "linux.dbus.message", Limit: 100})
		if readErr != nil {
			return report, readErr
		}
		for _, ev := range rows {
			raw, e := store.Raw("fixture", run, ev.Artifact)
			if e != nil {
				return report, e
			}
			var msg map[string]any
			json.Unmarshal(raw, &msg)
			if msg["member"] == "Lookup" {
				observedCall = msg
				evidenceRefs = []string{run + "/" + ev.ID}
				break
			}
		}
		if observedCall != nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if observedCall == nil {
		return report, errors.New("no observed native call")
	}
	discoveryReport := map[string]any{"call": observedCall, "visible_result": json.RawMessage(discovery), "ui_ref": uiRef, "evidence": evidenceRefs, "binding": desktop.Binding}
	save(filepath.Join(root, "outputs/linux-dbus-operation-discovery.json"), discoveryReport)
	fmt.Println("Discovery saved to outputs/linux-dbus-operation-discovery.json")
	method := spaces.DBusMethod{BusName: observedCall["destination"].(string), ObjectPath: observedCall["path"].(string), Interface: observedCall["interface"].(string), Member: observedCall["member"].(string), MaxInputBytes: 200, MaxOutputBytes: 65536, MaxCalls: 4, ReadOnlyAssurance: "Controlled fixture source reviewed: Lookup only reads the in-memory catalog and returns JSON."}
	if err = method.Validate(); err != nil {
		return report, err
	}
	report["method"] = method
	sourcePath := filepath.Join(root, "examples/linuxdbus/workflow.go")
	for i := 0; i < 240; i++ {
		if _, e := os.Stat(sourcePath); e == nil {
			break
		}
		time.Sleep(time.Second)
	}
	source, err := os.ReadFile(sourcePath)
	if err != nil {
		return report, err
	}
	rpc, err := spaces.StartDBus(ctx, cfg, target, desktop.Binding, method, checkpoint)
	if err != nil {
		return report, err
	}
	defer func() { err = errors.Join(err, rpc.Close()) }()
	report["rpc_binding"] = rpc.Ready
	if rpc.Ready.ProcessID != desktop.Binding.ProcessID {
		return report, errors.New("native process mismatch")
	}
	// Reject a different bus service before invoking any method on it.
	wrong := method
	wrong.BusName = "org.freedesktop.DBus"
	if _, e := spaces.StartDBus(ctx, cfg, target, desktop.Binding, wrong, checkpoint); e == nil {
		return report, errors.New("daemon authority admitted")
	}
	checks["reserved_bus_authority_refused"] = true
	for _, value := range []string{strings.Repeat("x", 201), "query\x00suffix"} {
		if _, e := rpc.Call(ctx, value); e == nil {
			return report, errors.New("invalid native argument admitted")
		}
	}
	checks["argument_bounds_enforced_before_call"] = true
	m := workflow.Manager{Root: filepath.Join(directory, "workflows"), Go: filepath.Join(root, "work/tools/go/bin/go")}
	v, err := m.Create(workflow.Spec{Name: "dbus-catalog", AccountID: "fixture", Mode: "application-api", Transport: "native", ReadOnly: true, TimeoutSeconds: 15, Operations: []string{"catalog.lookup"}, Evidence: evidenceRefs, Source: string(source)})
	if err != nil {
		return report, err
	}
	if v, err = m.Build(ctx, v.ID); err != nil {
		return report, err
	}
	report["version_id"] = v.ID
	var refs []string
	op := nativebroker.Operation{ID: "catalog.lookup", ReadOnly: true, MaxCalls: 1, Handle: func(callCtx context.Context, args json.RawMessage) (json.RawMessage, error) {
		var request struct {
			Query string `json:"query"`
		}
		dec := json.NewDecoder(bytes.NewReader(args))
		dec.DisallowUnknownFields()
		if e := dec.Decode(&request); e != nil {
			return nil, e
		}
		reply, e := rpc.Call(callCtx, request.Query)
		if e != nil {
			return nil, e
		}
		raw, _ := json.Marshal(map[string]any{"arguments": json.RawMessage(args), "reply": reply})
		ev, e := store.Append(evidence.Event{RunID: run, AccountID: "fixture", EnvironmentID: "linux-catalog", Kind: "linux.dbus.operation", ProcessID: reply.ProcessID, SessionID: desktop.Binding.BootID, Data: map[string]any{"operation": "catalog.lookup", "bus_id": reply.BusID, "owner": reply.Owner, "process_start": reply.ProcessStart, "source": "host-attested direct D-Bus call; no UI input", "bytes": len(raw)}}, raw)
		if e != nil {
			return nil, e
		}
		refs = append(refs, run+"/"+ev.ID)
		return reply.Result, nil
	}}
	comparisons := []workflow.Validation{}
	for _, query := range []string{"red", "absent", "blue"} {
		expected, ref, e := ui(query)
		if e != nil {
			return report, e
		}
		input, _ := json.Marshal(map[string]string{"query": query})
		refs = nil
		result, e := m.RunApplication(ctx, v.ID, input, true, []nativebroker.Operation{op})
		if e != nil || !same(expected, result.Output) || result.Native == nil || result.Native.Calls["catalog.lookup"] != 1 {
			return report, errors.Join(errors.New("native Go differs from fresh visible result"), e)
		}
		test := workflow.Validation{Input: input, Expected: expected, Actual: result.Output, OutcomeEvidence: ref, NativeOutcome: "controlled-linux-json", Native: result.Native, NativeEvidence: append([]string{ref}, refs...), Execution: result.Execution, At: time.Now().UTC(), Match: true}
		v, e = m.RecordValidation(v.ID, test)
		if e != nil {
			return report, e
		}
		comparisons = append(comparisons, test)
	}
	report["comparisons"] = comparisons
	checks["three_fresh_cua_go_comparisons"] = v.Validated
	expected, ref, err := ui("notebook")
	if err != nil {
		return report, err
	}
	refs = nil
	result, err := m.RunApplication(ctx, v.ID, []byte(`{"query":"notebook"}`), false, []nativebroker.Operation{op})
	if err != nil {
		return report, err
	}
	if !same(expected, result.Output) {
		return report, errors.New("held-out routine result differs from UI")
	}
	report["routine_result"] = result
	report["routine_ui_ref"] = ref
	report["routine_native_evidence"] = refs
	checks["held_out_normal_execution"] = true
	if _, e := rpc.Call(ctx, "blue"); e == nil {
		return report, errors.New("transport call budget bypass")
	}
	checks["transport_call_budget_enforced"] = true
	if err = rpc.Close(); err != nil {
		return report, err
	}
	checks["rpc_drain_verified"] = true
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
	save("outputs/linux-dbus-operation-checks.json", report)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("Verified direct D-Bus adapter and controlled saved Go; public product integration remains pending.")
}
