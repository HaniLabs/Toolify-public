//go:build darwin && cgo

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/appleevents"
)

func fixtureSignal(t appleevents.Target, signal syscall.Signal) error {
	if t.BundleID != "org.workflow.NativeAppleEventFixture" || t.PID <= 1 {
		return errors.New("controlled fixture required")
	}
	p, e := unix.SysctlKinfoProc("kern.proc.pid", t.PID)
	if e != nil {
		return e
	}
	id := fmt.Sprintf("%d:%d:%d", p.Proc.P_pid, p.Proc.P_starttime.Sec, p.Proc.P_starttime.Usec)
	if id != t.ProcessIdentity || p.Eproc.Ucred.Uid != uint32(os.Getuid()) {
		return errors.New("fixture identity changed")
	}
	return syscall.Kill(t.PID, signal)
}
func verifyWorker(ctx context.Context, target appleevents.Target, method appleevents.Method, report map[string]any) error {
	binary, e := os.Executable()
	if e != nil {
		return e
	}
	supervisor := appleevents.Supervisor{Executable: binary}
	checks := report["checks"].(map[string]bool)
	result, e := supervisor.Call(ctx, target, method, "notebook")
	if e != nil || !result.ReplyVerified || !result.WorkerClosed || result.WorkerPID <= 1 {
		return errors.Join(errors.New("contained real API call failed"), e)
	}
	var value struct {
		Total int `json:"total_stock"`
	}
	if json.Unmarshal(result.Result, &value) != nil || value.Total != 10 {
		return errors.New("contained API output mismatch")
	}
	report["worker_success_receipt"] = result
	checks["contained_worker_real_reply"] = true
	// The parent keeps Cua ownership while an independent watchdog ensures this
	// controlled test never leaves the app stopped if an assertion fails.
	if e = fixtureSignal(target, syscall.SIGSTOP); e != nil {
		return e
	}
	var once sync.Once
	var resumeErr error
	resumeNow := func() error { once.Do(func() { resumeErr = fixtureSignal(target, syscall.SIGCONT) }); return resumeErr }
	resume := time.AfterFunc(4*time.Second, func() { _ = resumeNow() })
	defer func() { resume.Stop(); _ = resumeNow() }()
	limited, cancel := context.WithTimeout(ctx, time.Second)
	began := time.Now()
	result, e = supervisor.Call(limited, target, method, "blue")
	cancel()
	elapsed := time.Since(began)
	report["worker_preflight_timeout_receipt"] = result
	report["worker_preflight_timeout_ms"] = elapsed.Milliseconds()
	if !errors.Is(e, context.DeadlineExceeded) || !result.WorkerClosed || result.Dispatched || result.DispatchUncertain || result.ReplyVerified || elapsed > 3*time.Second {
		return fmt.Errorf("uncontained preflight: %+v %v %v", result, elapsed, e)
	}
	checks["permission_stall_worker_reaped"] = true
	if e = resumeNow(); e != nil {
		return e
	}
	resume.Stop()
	limited, cancel = context.WithTimeout(ctx, time.Second)
	began = time.Now()
	result, e = supervisor.Call(limited, target, method, "__workflow_slow_lookup__")
	cancel()
	elapsed = time.Since(began)
	report["worker_dispatch_cancel_receipt"] = result
	report["worker_dispatch_cancel_ms"] = elapsed.Milliseconds()
	if !errors.Is(e, context.DeadlineExceeded) || !result.WorkerClosed || !result.DispatchUncertain || result.ReplyVerified || len(result.Result) > 0 || elapsed > 3*time.Second {
		return fmt.Errorf("in-flight worker cancellation contract failed: %+v %v %v", result, elapsed, e)
	}
	checks["worker_cancel_preserves_dispatch_uncertainty"] = true
	// The worker is gone; its target handler is not canceled. Wait beyond the
	// controlled seven-second handler before a different health query. A second
	// immediate call can itself time out while queued behind the slow handler.
	timer := time.NewTimer(8 * time.Second)
	select {
	case <-ctx.Done():
		timer.Stop()
		return ctx.Err()
	case <-timer.C:
	}
	result, e = supervisor.Call(ctx, target, method, "notebook")
	if e != nil || !result.WorkerClosed || !result.ReplyVerified {
		return errors.Join(errors.New("app unavailable after worker cancellation"), e)
	}
	checks["app_survives_worker_cancellation"] = true
	report["worker_recovered_receipt"] = result
	if e = verifyWorkerParentLoss(ctx, binary, target, method, report); e != nil {
		return e
	}
	return nil
}

func verifyWorkerParentLoss(ctx context.Context, binary string, target appleevents.Target, method appleevents.Method, report map[string]any) error {
	if e := fixtureSignal(target, syscall.SIGSTOP); e != nil {
		return e
	}
	var once sync.Once
	var resumeErr error
	resume := func() error { once.Do(func() { resumeErr = fixtureSignal(target, syscall.SIGCONT) }); return resumeErr }
	watchdog := time.AfterFunc(5*time.Second, func() { _ = resume() })
	defer func() { watchdog.Stop(); _ = resume() }()
	raw, _ := json.Marshal(map[string]any{"target": target, "method": method})
	parent := exec.CommandContext(ctx, binary, "appleevent-parent-probe")
	parent.Stdin = bytes.NewReader(raw)
	out, e := parent.StdoutPipe()
	if e != nil {
		return e
	}
	if e = parent.Start(); e != nil {
		return e
	}
	defer func() { _ = parent.Process.Kill(); _ = parent.Wait() }()
	type started struct {
		PID int `json:"worker_pid"`
	}
	ready := make(chan started, 1)
	go func() { var s started; _ = json.NewDecoder(out).Decode(&s); ready <- s }()
	var pid int
	select {
	case s := <-ready:
		pid = s.PID
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(2 * time.Second):
		return errors.New("parent-loss probe worker did not start")
	}
	p, e := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if e != nil || pid <= 1 || p.Eproc.Ppid != int32(parent.Process.Pid) {
		return errors.New("probe worker not a live child of the owned parent")
	}
	birth := p.Proc.P_starttime
	if e = parent.Process.Kill(); e != nil {
		return e
	}
	_ = parent.Wait()
	began := time.Now()
	for time.Since(began) < 3*time.Second {
		now, e := unix.SysctlKinfoProc("kern.proc.pid", pid)
		// x/sys can report EIO when sysctl returns a zero-length record for
		// a vanished process. Do not equate EIO with exit: confirm ESRCH using
		// the independent kernel liveness check before accepting absence.
		absent := e != nil && errors.Is(syscall.Kill(pid, 0), syscall.ESRCH)
		if e != nil && !absent {
			return fmt.Errorf("worker liveness unavailable: %w", e)
		}
		if absent || now.Proc.P_pid != int32(pid) || now.Proc.P_starttime != birth || now.Proc.P_stat == 5 {
			report["worker_parent_loss"] = map[string]any{"parent_pid": parent.Process.Pid, "worker_pid": pid, "worker_exit_observed": true, "elapsed_ms": time.Since(began).Milliseconds(), "dispatch_authorized": false}
			report["checks"].(map[string]bool)["worker_exits_after_parent_loss"] = true
			return resume()
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(25 * time.Millisecond):
		}
	}
	return errors.New("worker survived parent loss beyond three seconds")
}
