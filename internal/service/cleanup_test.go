package service

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func cleanupFixture(t *testing.T, body string) *Service {
	t.Helper()
	if runtime.GOOS != "darwin" || runtime.GOARCH != "arm64" {
		t.Skip("measured adapter")
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("Python required")
	}
	s, err := New(t.TempDir(), "go", "cua")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	s.AndroidPython = python
	s.AndroidBridge = filepath.Join(t.TempDir(), "proof.py")
	if err = os.WriteFile(s.AndroidBridge, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	s.state.Environments["env"] = Environment{ID: "env", Kind: "android-emulator", AndroidPackage: "com.android.settings"}
	s.state.Accounts["a"] = Account{ID: "a", EnvironmentID: "env", State: "disconnected", ChangePending: true, ChangeError: "cleanup failed", Updated: time.Now().Add(-time.Hour)}
	s.activityLocked("a").blocked = true
	s.state.Captures["run"] = CaptureRecord{RunID: "run", AccountID: "a", EnvironmentID: "env", State: "interrupted", CleanupError: "original shutdown unknown", Ended: time.Now()}
	s.state.Tasks["task"] = Task{ID: "task", AccountID: "a", RunID: "run", State: "interrupted"}
	return s
}

const cleanupProof = `import json,sys
print(json.dumps({'result':{'method':'local-android-host-quiescence-v1','state_directory':sys.argv[2],'host_lock_held':True,'runtime_processes_absent':True,'private_ports_clear':True}}),flush=True)
sys.stdin.buffer.read(1)
`

func TestAndroidCleanupRecoveryPreservesHistoryAndDoesNotReconnect(t *testing.T) {
	s := cleanupFixture(t, cleanupProof)
	s.state.Captures["foreign"] = CaptureRecord{RunID: "foreign", AccountID: "another", EnvironmentID: "env", State: "interrupted", CleanupError: "unknown"}
	call := func(principal, run string) error {
		_, err := s.Call(context.Background(), principal, "capture.verify_cleanup", map[string]any{"account_id": "a", "run_id": run})
		return err
	}
	if call("reader", "run") == nil || call("owner", "foreign") == nil {
		t.Fatal("unauthorized proof")
	}
	if err := call("owner", "run"); err != nil {
		t.Fatal(err)
	}
	r := s.state.Captures["run"]
	a := s.state.Accounts["a"]
	if r.CleanupVerification == nil || r.CleanupError != "original shutdown unknown" || r.State != "interrupted" || s.state.Tasks["task"].State != "interrupted" {
		t.Fatal("history rewritten")
	}
	if a.State != "disconnected" || a.ChangePending || s.activityLocked("a").blocked {
		t.Fatal("incorrect account settlement")
	}
	if call("owner", "run") == nil {
		t.Fatal("duplicate recovery")
	}
	root := s.root
	s.Close()
	reopened, err := New(root, "go", "cua")
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if reopened.state.Captures["run"].cleanupUnresolved() {
		t.Fatal("verified fence returned after restart")
	}
}
func TestAndroidCleanupRefusesActiveWorkAndIncompleteProof(t *testing.T) {
	s := cleanupFixture(t, strings.Replace(cleanupProof, "'private_ports_clear':True", "'private_ports_clear':False", 1))
	args := map[string]any{"account_id": "a", "run_id": "run"}
	s.leases["env"] = "live"
	if _, err := s.Call(context.Background(), "owner", "capture.verify_cleanup", args); err == nil {
		t.Fatal("active lease bypass")
	}
	delete(s.leases, "env")
	if _, err := s.Call(context.Background(), "owner", "capture.verify_cleanup", args); err == nil {
		t.Fatal("bad proof admitted")
	}
	if !s.state.Captures["run"].cleanupUnresolved() || !s.activityLocked("a").blocked || s.leases["env"] != "" {
		t.Fatal("failed proof lost fence")
	}
	if validateAccess(Account{Principals: []string{"reader"}, Grants: map[string][]string{"reader": {"capture.verify_cleanup"}}}) == nil {
		t.Fatal("recovery delegated")
	}
}

func TestAndroidCleanupPersistenceFailureKeepsFence(t *testing.T) {
	s := cleanupFixture(t, cleanupProof)
	path := filepath.Join(s.root, "state.json")
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Call(context.Background(), "owner", "capture.verify_cleanup", map[string]any{"account_id": "a", "run_id": "run"}); err == nil {
		t.Fatal("failed state write accepted")
	}
	if !s.state.Captures["run"].cleanupUnresolved() || !s.activityLocked("a").blocked {
		t.Fatal("persistence failure cleared fence")
	}
}
func TestAndroidCleanupCancellationAndConcurrentAccountChanges(t *testing.T) {
	s := cleanupFixture(t, "import time\ntime.sleep(60)\n")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := s.Call(ctx, "owner", "capture.verify_cleanup", map[string]any{"account_id": "a", "run_id": "run"})
		done <- err
	}()
	deadline := time.Now().Add(3 * time.Second)
	for {
		s.mu.Lock()
		leased := s.leases["env"] != ""
		s.mu.Unlock()
		if leased {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("verification did not acquire lease")
		}
		time.Sleep(time.Millisecond)
	}
	if _, err := s.Call(context.Background(), "owner", "account.reconnect", map[string]any{"account_id": "a"}); err == nil {
		t.Fatal("policy raced verification")
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("canceled verification succeeded")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cancellation did not settle")
	}
	if !s.state.Captures["run"].cleanupUnresolved() || !s.activityLocked("a").blocked || s.leases["env"] != "" {
		t.Fatal("cancellation lost fence or leaked lease")
	}
}
