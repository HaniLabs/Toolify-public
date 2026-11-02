//go:build darwin

package cua

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/gofrs/flock"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/storage"
)

func TestNativeRecoveryRequiresDaemonAndProxyAbsence(t *testing.T) {
	dir := t.TempDir()
	start := func() (*exec.Cmd, OwnedProcess) {
		cmd := exec.CommandContext(context.Background(), "/bin/sleep", "30")
		configureHostProbe(cmd)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
		id, live, err := processIdentity(cmd.Process.Pid)
		if err != nil || !live {
			t.Fatal(err)
		}
		return cmd, OwnedProcess{PID: cmd.Process.Pid, Identity: id}
	}
	proxy, p := start()
	daemon, d := start()
	o := NativeOwnership{Client: p, Daemon: d, ProcessGroup: p.PID, Session: "workflow-native-0123456789abcdef", Socket: "/tmp/unused-native-recovery.sock"}
	fence := filepath.Join(dir, "native-desktop.pending.json")
	if err := storage.WriteJSON(fence, o); err != nil {
		t.Fatal(err)
	}
	calls := 0
	persist := func(proof NativeCleanupProof) error {
		calls++
		if !proof.OriginalDaemonGone || !proof.ProxyGroupGone || proof.ActionReplayed || proof.OutcomeVerified || len(proof.OwnershipSHA256) != 64 {
			t.Fatal(proof)
		}
		lock := flock.New(filepath.Join(dir, "native-desktop.lock"))
		defer lock.Close()
		if held, err := lock.TryLock(); err != nil || held {
			t.Fatal("recovery lease not held", err)
		}
		if _, err := os.Stat(fence); err != nil {
			t.Fatal("fence removed before receipt", err)
		}
		return nil
	}
	refuse := func(candidate NativeOwnership) {
		t.Helper()
		before := calls
		if _, err := recoverNativeIn(context.Background(), candidate, persist, dir); err == nil {
			t.Fatal("unsafe recovery admitted")
		}
		if before != calls {
			t.Fatal("unsafe proof persisted")
		}
		if _, err := os.Stat(fence); err != nil {
			t.Fatal("fence lost", err)
		}
	}
	refuse(o) // Both processes alive.
	proxy.Process.Kill()
	proxy.Wait()
	refuse(o) // Original daemon still alive, even with no proxy.
	daemon.Process.Kill()
	daemon.Wait()
	legacy := o
	legacy.Daemon = OwnedProcess{}
	refuse(legacy)
	wrong := o
	wrong.Session = "workflow-native-abcdef0123456789"
	refuse(wrong)
	lock := flock.New(filepath.Join(dir, "native-desktop.lock"))
	if held, err := lock.TryLock(); err != nil || !held {
		t.Fatal(err)
	}
	refuse(o)
	lock.Close()
	if _, err := recoverNativeIn(context.Background(), o, func(NativeCleanupProof) error { return errors.New("receipt unavailable") }, dir); err == nil {
		t.Fatal("lost receipt admitted")
	}
	if _, err := os.Stat(fence); err != nil {
		t.Fatal("failed receipt removed fence", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := recoverNativeIn(ctx, o, persist, dir); err == nil {
		t.Fatal("canceled recovery admitted")
	}
	proof, err := recoverNativeIn(context.Background(), o, persist, dir)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatal(calls)
	}
	if _, err := os.Stat(fence); !os.IsNotExist(err) {
		t.Fatal("fence not removed", err)
	}
	if _, err := recoverNativeIn(context.Background(), o, func(NativeCleanupProof) error { t.Fatal("absence alone accepted"); return nil }, dir); err == nil {
		t.Fatal("missing fence admitted without receipt")
	}
	if _, err := recoverNativeWithProofIn(context.Background(), o, &proof, func(NativeCleanupProof) error { return nil }, dir); err != nil {
		t.Fatal("durable receipt could not finish interrupted transition", err)
	}
	wrongProof := proof
	wrongProof.OwnershipSHA256 = "wrong"
	if _, err := recoverNativeWithProofIn(context.Background(), o, &wrongProof, func(NativeCleanupProof) error { t.Fatal("wrong receipt accepted"); return nil }, dir); err == nil {
		t.Fatal("mismatched receipt admitted")
	}
	other := o
	other.Session = "workflow-native-abcdef0123456789"
	if err := storage.WriteJSON(fence, other); err != nil {
		t.Fatal(err)
	}
	if _, err := recoverNativeWithProofIn(context.Background(), o, &proof, func(NativeCleanupProof) error { t.Fatal("foreign fence admitted"); return nil }, dir); err == nil {
		t.Fatal("prior receipt removed another session fence")
	}
}

func TestNativePreparedCheckpointRecoversWithoutFenceOrDaemonRestart(t *testing.T) {
	dir := t.TempDir()
	cmd := exec.CommandContext(context.Background(), "/bin/sleep", "30")
	configureHostProbe(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	id, live, err := processIdentity(cmd.Process.Pid)
	if err != nil || !live {
		t.Fatal(err)
	}
	daemonID, _, err := processIdentity(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	o := NativeOwnership{Client: OwnedProcess{PID: cmd.Process.Pid, Identity: id}, Daemon: OwnedProcess{PID: os.Getpid(), Identity: daemonID}, ProcessGroup: cmd.Process.Pid, Session: "workflow-native-0123456789abcdef", Socket: "/tmp/absent.sock"}
	cp := NativeCheckpoint{Version: 1, Ownership: o, Phase: "prepared", UpdatedAt: time.Now().UTC(), NoToolsDispatched: true}
	if _, err = recoverNativeCheckpointIn(context.Background(), o, &cp, nil, func(NativeCleanupProof) error { t.Fatal("live proxy admitted"); return nil }, dir); err == nil {
		t.Fatal("live proxy admitted")
	}
	cmd.Process.Kill()
	cmd.Wait()
	proof, err := recoverNativeCheckpointIn(context.Background(), o, &cp, nil, func(NativeCleanupProof) error { return nil }, dir)
	if err != nil || !proof.NoToolsDispatched || proof.OriginalDaemonGone || proof.SessionEndAcknowledged || proof.OutcomeVerified {
		t.Fatal(proof, err)
	}
	active := cp
	active.Phase = "dispatch-enabled"
	active.NoToolsDispatched = false
	if _, err = recoverNativeCheckpointIn(context.Background(), o, &active, nil, func(NativeCleanupProof) error { t.Fatal("active daemon allowed"); return nil }, dir); err == nil {
		t.Fatal("active checkpoint bypassed daemon check")
	}
	bad := cp
	bad.SessionEndAcknowledged = true
	if _, err = recoverNativeCheckpointIn(context.Background(), o, &bad, nil, func(NativeCleanupProof) error { t.Fatal("contradictory checkpoint allowed"); return nil }, dir); err == nil {
		t.Fatal("invalid checkpoint")
	}
	foreign := o
	foreign.Session = "workflow-native-abcdef0123456789"
	if err = storage.WriteJSON(filepath.Join(dir, "native-desktop.pending.json"), foreign); err != nil {
		t.Fatal(err)
	}
	if _, err = recoverNativeCheckpointIn(context.Background(), o, &cp, nil, func(NativeCleanupProof) error { t.Fatal("foreign pending removed"); return nil }, dir); err == nil {
		t.Fatal("foreign pending removed")
	}
}

func TestNativeRecoveryRejectsFenceSymlink(t *testing.T) {
	dir := t.TempDir()
	o := NativeOwnership{Client: OwnedProcess{PID: 100, Identity: "100:1:0"}, Daemon: OwnedProcess{PID: 101, Identity: "101:1:0"}, ProcessGroup: 100, Session: "workflow-native-0123456789abcdef", Socket: "/tmp/test.sock"}
	target := filepath.Join(dir, "target")
	if err := storage.WriteJSON(target, o); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "native-desktop.pending.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := recoverNativeIn(context.Background(), o, func(NativeCleanupProof) error { t.Fatal("symlink accepted"); return nil }, dir); err == nil {
		t.Fatal("symlink accepted")
	}
}
