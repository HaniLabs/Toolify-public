package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/appleevents"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/cua"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/nativebroker"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

func equalJSON(a, b []byte) bool {
	canonical := func(raw []byte) []byte {
		var v any
		d := json.NewDecoder(bytes.NewReader(raw))
		d.UseNumber()
		if d.Decode(&v) != nil {
			return nil
		}
		out, _ := json.Marshal(v)
		return out
	}
	x, y := canonical(a), canonical(b)
	return x != nil && y != nil && bytes.Equal(x, y)
}
func verifyWorkflow(ctx context.Context, root, dir string, d *cua.Native, target appleevents.Target, method appleevents.Method, report map[string]any) error {
	checks := map[string]bool{}
	report["checks"] = checks
	store, e := evidence.New(filepath.Join(dir, "evidence"))
	if e != nil {
		return e
	}
	run := evidence.ID()
	report["run_id"] = run
	emit := func(kind string, data any) (string, error) {
		raw, e := json.Marshal(data)
		if e != nil {
			return "", e
		}
		sum := sha256.Sum256(raw)
		event, e := store.Append(evidence.Event{RunID: run, AccountID: "fixture", EnvironmentID: "macos-appleevent-fixture", ProcessID: target.PID, SessionID: d.Ownership.Session, TargetType: "macos-process", Kind: kind, Clock: evidence.Clock{Source: "host-wall", Normalized: time.Now().UTC(), UncertaintyMS: -1, Basis: "host receipt; no inferred UI-to-API causality"}, Data: map[string]any{"bytes": len(raw), "sha256": hex.EncodeToString(sum[:]), "process_identity": target.ProcessIdentity, "redaction": "protected raw observation"}}, raw)
		return run + "/" + event.ID, e
	}
	observe := func() (cua.NativeSnapshot, string, error) {
		for attempt := 0; attempt < 5; attempt++ {
			snap, _, e := d.Observe(ctx)
			if e != nil {
				return snap, "", e
			}
			if snap.Truncated {
				continue
			}
			ref, e := emit("desktop.ui", snap)
			return snap, ref, e
		}
		return cua.NativeSnapshot{}, "", errors.New("five native snapshots truncated")
	}
	control := func(label, verb, value string) error {
		snap, _, e := observe()
		if e != nil {
			return e
		}
		var token string
		count := 0
		for _, n := range snap.Nodes {
			if n.Label == label {
				token = n.Token
				count++
			}
		}
		if count != 1 {
			return errors.New("ambiguous fixture control")
		}
		receipt, e := d.Act(ctx, snap.ID, token, verb, value)
		_, audit := emit("action.receipt", map[string]any{"label": label, "verb": verb, "value": value, "receipt": receipt})
		return errors.Join(e, audit)
	}
	outcome := func() (json.RawMessage, string, error) {
		snap, ref, e := observe()
		if e != nil {
			return nil, "", e
		}
		var value string
		count := 0
		for _, n := range snap.Nodes {
			if n.Label == "Result" && n.Role == "AXStaticText" {
				value, _ = n.Value.(string)
				count++
			}
		}
		if count != 1 || len(value) > 65536 || !json.Valid([]byte(value)) {
			return nil, "", errors.New("unique protected JSON outcome absent")
		}
		return json.RawMessage(value), ref, nil
	}
	lookup := func(q string) (json.RawMessage, string, error) {
		if e := control("Search products", "set_value", q); e != nil {
			return nil, "", e
		}
		if e := control("Lookup", "press", ""); e != nil {
			return nil, "", e
		}
		raw, ref, e := outcome()
		if e != nil {
			return nil, "", e
		}
		var v struct {
			Query string `json:"query"`
		}
		if json.Unmarshal(raw, &v) != nil || v.Query != q {
			return nil, "", errors.New("UI argument echo mismatch")
		}
		return raw, ref, nil
	}
	expected, discovery, e := lookup("blue")
	if e != nil {
		return e
	}
	direct, e := appleevents.Call(ctx, target, method, "blue")
	if e != nil {
		return e
	}
	directRef, e := emit("macos.appleevent.operation", direct)
	if e != nil {
		return e
	}
	if !equalJSON(expected, direct.Result) {
		return errors.New("initial API differs from Cua result")
	}
	checks["real_api_matches_cua_discovery"] = true
	source, e := os.ReadFile(filepath.Join(root, "examples/macosappleevents/workflow.go"))
	if e != nil {
		return e
	}
	manager := workflow.Manager{Root: filepath.Join(dir, "workflows"), Go: filepath.Join(root, "work/tools/go/bin/go")}
	version, e := manager.Create(workflow.Spec{Name: "macos-appleevent-catalog", AccountID: "fixture", Mode: "application-api", Transport: "native", ReadOnly: true, TimeoutSeconds: 15, Operations: []string{"macos.catalog.lookup"}, Evidence: []string{discovery, directRef}, Source: string(source)})
	if e != nil {
		return e
	}
	if _, e = manager.Build(ctx, version.ID); e != nil {
		return e
	}
	report["version_id"] = version.ID
	binary, e := os.Executable()
	if e != nil {
		return e
	}
	supervisor := appleevents.Supervisor{Executable: binary}
	var refs []string
	var last json.RawMessage
	op := nativebroker.Operation{ID: "macos.catalog.lookup", ReadOnly: true, MaxCalls: 1, Handle: func(callCtx context.Context, args json.RawMessage) (json.RawMessage, error) {
		var p map[string]json.RawMessage
		var q *string
		if json.Unmarshal(args, &p) != nil || len(p) != 1 || json.Unmarshal(p["query"], &q) != nil || q == nil {
			return nil, errors.New("exact query string required")
		}
		receipt, callErr := supervisor.Call(callCtx, target, method, *q)
		ref, saveErr := emit("macos.appleevent.operation", map[string]any{"arguments": json.RawMessage(args), "receipt": receipt})
		refs = append(refs, ref)
		if callErr != nil || saveErr != nil {
			return nil, errors.Join(callErr, saveErr)
		}
		last = append(json.RawMessage(nil), receipt.Result...)
		return receipt.Result, nil
	}}
	comparisons := []workflow.Validation{}
	for _, q := range []string{"blue", "red", "missing-product"} {
		expected, ref, e := lookup(q)
		if e != nil {
			return e
		}
		input, _ := json.Marshal(map[string]string{"query": q})
		refs = nil
		last = nil
		result, e := manager.RunApplication(ctx, version.ID, input, true, []nativebroker.Operation{op})
		if e != nil || !equalJSON(expected, result.Output) || !equalJSON(last, result.Output) || result.Native == nil || result.Native.Calls[op.ID] != 1 {
			return errors.Join(errors.New("native Go differs from fresh Cua/API evidence"), e)
		}
		after, _, e := outcome()
		if e != nil || !equalJSON(expected, after) {
			return errors.Join(errors.New("application API changed visible result"), e)
		}
		record := workflow.Validation{Input: input, Expected: expected, Actual: result.Output, OutcomeEvidence: ref, NativeOutcome: "macos.appleevent.json", Native: result.Native, NativeEvidence: append([]string(nil), refs...), Execution: result.Execution, At: time.Now().UTC(), Match: true}
		version, e = manager.RecordValidation(version.ID, record)
		if e != nil {
			return e
		}
		comparisons = append(comparisons, record)
	}
	if !version.Validated {
		return errors.New("saved Go not validated")
	}
	report["comparisons"] = comparisons
	checks["three_changed_input_go_comparisons"] = true
	checks["api_preserves_observed_ui"] = true
	expected, ref, e := lookup("notebook")
	if e != nil {
		return e
	}
	refs = nil
	last = nil
	result, e := manager.RunApplication(ctx, version.ID, []byte(`{"query":"notebook"}`), false, []nativebroker.Operation{op})
	if e != nil || !equalJSON(expected, result.Output) || !equalJSON(last, result.Output) {
		return errors.Join(errors.New("held-out native Go mismatch"), e)
	}
	report["routine_result"] = result
	report["routine_ui_ref"] = ref
	report["routine_native_refs"] = refs
	checks["held_out_saved_go_lookup"] = true
	bad := target
	bad.ProcessIdentity = fmt.Sprintf("%d:1:1", target.PID)
	rejected, e := appleevents.Call(ctx, bad, method, "blue")
	if e == nil || rejected.Dispatched {
		return errors.New("wrong process birth admitted")
	}
	checks["wrong_process_birth_refused"] = true
	bad = target
	bad.BundleID = "org.workflow.Other"
	rejected, e = appleevents.Call(ctx, bad, method, "blue")
	if e == nil || rejected.Dispatched {
		return errors.New("wrong bundle admitted")
	}
	checks["wrong_bundle_refused"] = true
	tight := method
	tight.MaxReplyBytes = 2
	rejected, e = appleevents.Call(ctx, target, tight, "blue")
	if e == nil || !rejected.Dispatched || rejected.ReplyVerified {
		return errors.New("oversized reply accepted")
	}
	checks["real_reply_bound_enforced"] = true
	absent := method
	absent.EventID = "noop"
	rejected, e = appleevents.Call(ctx, target, absent, "blue")
	if e == nil || !rejected.Dispatched || rejected.ReplyVerified {
		return errors.New("unhandled method accepted")
	}
	report["unhandled_method_receipt"] = rejected
	checks["unhandled_event_refused"] = true
	recovered, recoverErr := appleevents.Call(ctx, target, method, "notebook")
	if recoverErr != nil || !equalJSON(recovered.Result, expected) {
		return errors.Join(errors.New("valid method broke after unhandled event"), recoverErr)
	}
	checks["valid_method_survives_unhandled_event"] = true
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	rejected, e = appleevents.Call(canceled, target, method, "blue")
	if !errors.Is(e, context.Canceled) || rejected.Dispatched {
		return errors.New("pre-canceled event dispatched")
	}
	checks["pre_dispatch_cancel_refused"] = true
	// The controlled handler delays its reply only after permission preflight.
	// Suspending the process before Call also blocks the OS permission check,
	// which has no caller-controlled deadline; see the retained preflight probe.
	fault := func(cancelInFlight bool) (receipt appleevents.Receipt, elapsed time.Duration, err error) {
		callCtx := ctx
		cancel := func() {}
		if cancelInFlight {
			callCtx, cancel = context.WithTimeout(ctx, time.Second)
		}
		defer cancel()
		started := time.Now()
		receipt, callErr := appleevents.Call(callCtx, target, method, "__workflow_slow_lookup__")
		elapsed = time.Since(started)
		if callErr == nil || !receipt.Dispatched || receipt.ReplyVerified || receipt.Status != -1712 || elapsed < time.Second || elapsed > 12*time.Second {
			return receipt, elapsed, fmt.Errorf("unexpected timeout receipt: %+v, elapsed %v, error %v", receipt, elapsed, callErr)
		}
		if cancelInFlight && !errors.Is(callErr, context.DeadlineExceeded) {
			return receipt, elapsed, errors.New("in-flight cancellation not reported")
		}
		// The expired send does not prove the app handler stopped. A fresh
		// serial app reply confirms it can handle a new request after that delay.
		healthy, healthErr := appleevents.Call(ctx, target, method, "notebook")
		if healthErr != nil || !equalJSON(healthy.Result, expected) {
			return receipt, elapsed, errors.Join(errors.New("app did not recover after slow reply"), healthErr)
		}
		return
	}
	timeoutReceipt, timeoutDuration, e := fault(false)
	if e != nil {
		return e
	}
	report["timeout_receipt"] = timeoutReceipt
	report["timeout_duration_ms"] = timeoutDuration.Milliseconds()
	checks["real_reply_timeout_refused"] = true
	cancelReceipt, cancelDuration, e := fault(true)
	if e != nil {
		return e
	}
	report["cancellation_receipt"] = cancelReceipt
	report["cancellation_duration_ms"] = cancelDuration.Milliseconds()
	checks["in_flight_cancel_drains_native_wait"] = true
	resumed, _, e := outcome()
	if e != nil || !equalJSON(resumed, expected) {
		return errors.Join(errors.New("controlled fixture did not recover with preserved UI"), e)
	}
	checks["slow_handler_recovered_with_preserved_ui"] = true
	rows, readErr := store.Search("fixture", evidence.Query{RunID: run, Limit: 200})
	if readErr != nil {
		return readErr
	}
	metadata, _ := json.Marshal(rows)
	if strings.Contains(string(metadata), "total_stock") || strings.Contains(string(metadata), "Search products") {
		return errors.New("raw observation leaked to metadata")
	}
	checks["evidence_payloads_protected"] = true
	if len(rows) == 0 {
		return errors.New("no evidence")
	}
	if _, e = store.Raw("other", run, rows[0].Artifact); e == nil {
		return errors.New("foreign artifact admitted")
	}
	checks["artifact_account_isolation"] = true
	if e := verifyWorker(ctx, target, method, report); e != nil {
		return e
	}
	return nil
}
