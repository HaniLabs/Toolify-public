//go:build darwin

// Controlled crash/recovery verifier. Only its private daemon/proxy are stopped.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/cua"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/storage"
)

var target = cua.NativeTarget{BundleID: "org.workflow.NativeFixture", WindowTitle: "Workflow Native Catalog"}

func identity(pid int) (cua.OwnedProcess, error) {
	rows, err := unix.SysctlKinfoProcSlice("kern.proc.pid", pid)
	if err != nil || len(rows) != 1 || int(rows[0].Eproc.Ucred.Uid) != os.Getuid() || rows[0].Proc.P_stat == 5 {
		return cua.OwnedProcess{}, errors.New("live owned process unavailable")
	}
	p := rows[0].Proc
	return cua.OwnedProcess{PID: pid, Identity: fmt.Sprintf("%d:%d:%d", pid, p.P_starttime.Sec, p.P_starttime.Usec)}, nil
}
func peer(socket string) (cua.OwnedProcess, error) {
	c, err := net.DialTimeout("unix", socket, time.Second)
	if err != nil {
		return cua.OwnedProcess{}, err
	}
	defer c.Close()
	raw, err := c.(*net.UnixConn).SyscallConn()
	if err != nil {
		return cua.OwnedProcess{}, err
	}
	var pid int
	var inner error
	err = raw.Control(func(fd uintptr) { pid, inner = unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID) })
	if err != nil || inner != nil {
		return cua.OwnedProcess{}, errors.Join(err, inner)
	}
	return identity(pid)
}
func stop(p cua.OwnedProcess, group bool) error {
	actual, err := identity(p.PID)
	if err != nil || actual != p {
		return errors.New("refusing to signal changed process identity")
	}
	pid := p.PID
	if group {
		pid = -pid
	}
	return syscall.Kill(pid, syscall.SIGKILL)
}
func values(s cua.NativeSnapshot) map[string]any {
	v := map[string]any{}
	for _, n := range s.Nodes {
		if n.Label == "Search products" || n.Label == "Result" {
			v[n.Label] = n.Value
		}
	}
	return v
}

type ready struct {
	Binding cua.NativeBinding `json:"binding"`
	Values  map[string]any    `json:"values"`
}

func child(root, socket, dir string) error {
	n, err := cua.StartNative(context.Background(), filepath.Join(root, "work/venv/bin/cua-driver"), socket, "workflow-native-"+evidence.ID(), target, func(o cua.NativeOwnership) error { return storage.WriteJSON(filepath.Join(dir, "ownership.json"), o) })
	if err != nil {
		return err
	}
	defer n.Close()
	s, _, err := n.Observe(context.Background())
	if err != nil {
		return err
	}
	if len(values(s)) != 2 {
		return errors.New("fixture values missing")
	}
	if err = storage.WriteJSON(filepath.Join(dir, "ready.json"), ready{n.Binding, values(s)}); err != nil {
		return err
	}
	// The parent deliberately kills this coordinator without calling Close.
	for {
		time.Sleep(time.Second)
	}
}

func run() (report map[string]any, err error) {
	root, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	dir := filepath.Join(root, "work", "mac-recovery-"+evidence.ID())
	if err = os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	checks := map[string]bool{}
	report = map[string]any{"timestamp": time.Now().UTC(), "state_directory": dir, "checks": checks, "controlled_fixture": true, "public_product_integration": false}
	cache, err := os.UserCacheDir()
	if err != nil {
		return report, err
	}
	shared := filepath.Join(cache, "cua-driver/cua-driver.sock")
	originalShared, err := peer(shared)
	if err != nil {
		return report, err
	}
	report["shared_daemon"] = originalShared
	short, err := os.MkdirTemp("/tmp", "wf-mac-recovery-")
	if err != nil {
		return report, err
	}
	defer os.RemoveAll(short)
	socket := filepath.Join(short, "s")
	if err = exec.CommandContext(ctx, "/usr/bin/open", "-n", "-g", "-a", "/Applications/CuaDriver.app", "--args", "serve", "--socket", socket, "--pid-file", filepath.Join(short, "pid"), "--no-permissions-gate", "--no-overlay").Run(); err != nil {
		return report, err
	}
	var daemon cua.OwnedProcess
	for i := 0; i < 100; i++ {
		daemon, err = peer(socket)
		if err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil || daemon == originalShared {
		return report, errors.New("private daemon unavailable")
	}
	defer func() {
		if p, e := identity(daemon.PID); e == nil && p == daemon {
			stop(daemon, false)
		}
	}()
	report["private_daemon"] = daemon
	exe, err := os.Executable()
	if err != nil {
		return report, err
	}
	log, err := os.Create(filepath.Join(dir, "child.log"))
	if err != nil {
		return report, err
	}
	defer log.Close()
	cmd := exec.CommandContext(ctx, exe, "child", root, socket, dir)
	cmd.Stdout, cmd.Stderr = log, log
	if err = cmd.Start(); err != nil {
		return report, err
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	var before ready
	for i := 0; i < 200; i++ {
		raw, e := os.ReadFile(filepath.Join(dir, "ready.json"))
		if e == nil && json.Unmarshal(raw, &before) == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if before.Binding.PID == 0 {
		return report, errors.New("native child admission failed; inspect child.log")
	}
	var owned cua.NativeOwnership
	raw, err := os.ReadFile(filepath.Join(dir, "ownership.json"))
	if err != nil || json.Unmarshal(raw, &owned) != nil || owned.Daemon != daemon {
		return report, errors.New("private ownership mismatch")
	}
	report["ownership"] = owned
	checks["private_daemon_pixels_and_tree"] = true
	if err = cmd.Process.Kill(); err != nil {
		return report, err
	}
	cmd.Wait()
	persist := func(p cua.NativeCleanupProof) error { return storage.WriteJSON(filepath.Join(dir, "recovery.json"), p) }
	if _, e := cua.RecoverNativeCleanup(ctx, owned, persist); e == nil || !strings.Contains(e.Error(), "proxy") {
		return report, fmt.Errorf("live proxy recovery not refused: %v", e)
	}
	checks["live_proxy_refused"] = true
	if err = stop(owned.Client, true); err != nil {
		return report, err
	}
	for i := 0; i < 50; i++ {
		if _, e := identity(owned.Client.PID); e != nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if _, e := cua.RecoverNativeCleanup(ctx, owned, persist); e == nil || !strings.Contains(e.Error(), "original native daemon still running") {
		return report, fmt.Errorf("live daemon recovery not refused: %v", e)
	}
	checks["live_daemon_refused_after_proxy_exit"] = true
	if err = stop(daemon, false); err != nil {
		return report, err
	}
	for i := 0; i < 50; i++ {
		if _, e := identity(daemon.PID); e != nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	fence := filepath.Join(cache, "workflow-program/native-desktop.pending.json")
	if _, e := cua.RecoverNativeCleanup(ctx, owned, func(cua.NativeCleanupProof) error { return errors.New("controlled receipt failure") }); e == nil || !strings.Contains(e.Error(), "controlled receipt failure") {
		return report, fmt.Errorf("receipt failure not retained: %v", e)
	}
	if _, e := os.Stat(fence); e != nil {
		return report, e
	}
	checks["failed_receipt_preserves_fence"] = true
	proof, err := cua.RecoverNativeCleanup(ctx, owned, func(p cua.NativeCleanupProof) error {
		n, e := cua.StartNative(ctx, filepath.Join(root, "work/venv/bin/cua-driver"), shared, "workflow-native-"+evidence.ID(), target, func(cua.NativeOwnership) error { return errors.New("unexpected checkpoint") })
		if e == nil {
			n.Close()
			return errors.New("recovery lease escaped")
		}
		if !strings.Contains(e.Error(), "already leased") {
			return e
		}
		checks["lease_held_through_receipt"] = true
		return persist(p)
	})
	if err != nil {
		return report, err
	}
	report["proof"] = proof
	if proof.ActionReplayed || proof.OutcomeVerified {
		return report, errors.New("process proof implies action outcome")
	}
	if _, e := os.Stat(fence); !os.IsNotExist(e) {
		return report, errors.New("recovered fence remains")
	}
	checks["verified_recovery_clears_fence"] = true
	n, err := cua.StartNative(ctx, filepath.Join(root, "work/venv/bin/cua-driver"), shared, "workflow-native-"+evidence.ID(), target, func(o cua.NativeOwnership) error { return storage.WriteJSON(filepath.Join(dir, "reattach.json"), o) })
	if err != nil {
		return report, err
	}
	defer func() { err = errors.Join(err, n.Close()) }()
	s, _, err := n.Observe(ctx)
	if err != nil {
		return report, err
	}
	if n.Binding != before.Binding || !reflect.DeepEqual(values(s), before.Values) {
		return report, errors.New("app state or binding changed")
	}
	checks["same_app_state_after_explicit_reattach"] = true
	if now, e := peer(shared); e != nil || now != originalShared {
		return report, errors.New("shared daemon changed")
	}
	checks["shared_daemon_preserved"] = true
	if err = n.Close(); err != nil {
		return report, err
	}
	checks["reattached_session_drained"] = true
	report["all_checks_passed"] = true
	return report, nil
}
func main() {
	// Harness-only identity-checked signaling for the public recovery verifier.
	if len(os.Args) == 4 && os.Args[1] == "signal-owned" {
		var owned cua.NativeOwnership
		raw, err := os.ReadFile(os.Args[2])
		if err == nil {
			err = json.Unmarshal(raw, &owned)
		}
		if err == nil {
			switch os.Args[3] {
			case "client":
				if owned.ProcessGroup != owned.Client.PID {
					err = errors.New("invalid owned group")
				} else {
					err = stop(owned.Client, true)
				}
			case "daemon":
				err = stop(owned.Daemon, false)
			default:
				err = errors.New("unknown owned process")
			}
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 5 && os.Args[1] == "child" {
		if err := child(os.Args[2], os.Args[3], os.Args[4]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	report, err := run()
	if report == nil {
		report = map[string]any{}
	}
	if err != nil {
		report["error"] = err.Error()
	}
	if e := storage.WriteJSON("outputs/macos-native-recovery-checks.json", report); e != nil {
		err = errors.Join(err, e)
	}
	checks, _ := report["checks"].(map[string]bool)
	fmt.Println("native recovery checks:", strconv.Itoa(len(checks)))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
