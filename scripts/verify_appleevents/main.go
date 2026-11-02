// Controlled Apple Event authorization/transport probe. Public product workflow
// routing is not implied by this internal verifier.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/appleevents"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/cua"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

func save(path string, v any) error {
	b, e := json.MarshalIndent(v, "", "  ")
	if e != nil {
		return e
	}
	return os.WriteFile(path, append(b, '\n'), 0600)
}
func run(ask, call, verify bool) (report map[string]any, err error) {
	root, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(root, "work", "appleevent-check-"+evidence.ID())
	if err = os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	report = map[string]any{"timestamp": time.Now().UTC(), "state_directory": dir, "asked_user": ask, "operation_requested": call || verify, "public_product_integration": false}
	d, err := cua.StartNativeTracked(ctx, filepath.Join(root, "work/venv/bin/cua-driver"), filepath.Join(os.Getenv("HOME"), "Library/Caches/cua-driver/cua-driver.sock"), "workflow-native-"+evidence.ID(), cua.NativeTarget{BundleID: "org.workflow.NativeAppleEventFixture", WindowTitle: "Workflow Native Catalog"}, func(cp cua.NativeCheckpoint) error { return save(filepath.Join(dir, "checkpoint.json"), cp) })
	if err != nil {
		return report, err
	}
	defer func() { e := d.Close(); report["cua_cleanup_verified"] = e == nil; err = errors.Join(err, e) }()
	target := appleevents.Target{PID: d.Binding.PID, ProcessIdentity: d.Binding.ProcessIdentity, BundleID: d.Binding.BundleID}
	method := appleevents.Method{EventClass: "WFLW", EventID: "look", MaxInputBytes: 4096, MaxReplyBytes: 65536, ReadOnlyAssurance: "This controlled fixture returns a static catalog search without changing UI, files, preferences or catalog state."}
	report["binding"] = d.Binding
	report["method"] = method
	receipt, e := appleevents.CheckPermission(ctx, target, method)
	report["permission_check"] = receipt
	if ask && e != nil {
		// A human may leave the permission dialog open indefinitely. Release the
		// Cua proxy/session and desktop lease before requesting consent.
		if closeErr := d.Close(); closeErr != nil {
			return report, closeErr
		}
		report["cua_closed_before_permission_request"] = true
		fmt.Println("macOS Automation consent requested for WorkflowNativeAppleEventFixture; no application operation will be sent")
		receipt, e = appleevents.RequestPermission(ctx, target, method)
		report["permission_request"] = receipt
	}
	if e != nil {
		return report, e
	}
	if call {
		receipt, e = appleevents.Call(ctx, target, method, "blue")
		report["call"] = receipt
		if e != nil {
			return report, e
		}
		var result struct {
			Query string `json:"query"`
			Total int    `json:"total_stock"`
		}
		if json.Unmarshal(receipt.Result, &result) != nil || result.Query != "blue" || result.Total != 19 {
			return report, errors.New("fixture API response mismatch")
		}
	}
	if verify {
		if err = verifyWorkflow(ctx, root, dir, d, target, method, report); err != nil {
			return report, err
		}
	}
	report["passed"] = true
	return report, nil
}
func main() {
	if len(os.Args) == 2 && os.Args[1] == "appleevent-parent-probe" {
		os.Exit(workerParentProbe())
	}
	if len(os.Args) == 2 && os.Args[1] == "appleevent-worker" {
		os.Exit(appleevents.WorkerMain())
	}
	ask := flag.Bool("request-permission", false, "Explicit owner setup only: request macOS consent without sending an application operation")
	send := flag.Bool("call", false, "Send the controlled read-only lookup after permission and binding checks")
	verify := flag.Bool("verify-workflow", false, "Compare the declared API and saved Go to fresh Cua outcomes")
	flag.Parse()
	if *ask && (*send || *verify) {
		fmt.Fprintln(os.Stderr, "permission setup and operation dispatch are separate commands")
		os.Exit(2)
	}
	r, e := run(*ask, *send, *verify)
	if r == nil {
		r = map[string]any{}
	}
	if e != nil {
		r["error"] = e.Error()
	}
	output := "outputs/macos-appleevent-probe.json"
	if *verify {
		output = "outputs/macos-appleevent-checks.json"
	}
	if err := save(output, r); err != nil {
		e = errors.Join(e, err)
	}
	b, _ := json.MarshalIndent(r, "", "  ")
	fmt.Println(string(b))
	if e != nil {
		os.Exit(1)
	}
}
