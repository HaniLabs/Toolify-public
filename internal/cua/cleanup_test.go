package cua

import (
	"context"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestBrowserInventoryRefusesGroupAndProfileUsers(t *testing.T) {
	o := &BrowserOwnership{PID: 123, ProcessGroup: 123, Identity: "123:1:1", ProfileDirectory: "/private/owned profile"}
	for _, raw := range []string{"", "garbled", "4 nope S process", "4 123 S helper-without-profile", "4 9 S browser --user-data-dir=/private/owned profile --flag"} {
		if checkBrowserInventory(raw, o) == nil {
			t.Fatal("incomplete or active inventory accepted", raw)
		}
	}
	for _, raw := range []string{"4 9 S unrelated", "123 123 Z defunct\n4 9 S unrelated"} {
		if err := checkBrowserInventory(raw, o); err != nil {
			t.Fatal(err)
		}
	}
}
func TestBrowserCleanupRequiresRecordedOwnership(t *testing.T) {
	for _, o := range []*BrowserOwnership{nil, {PID: 123, ProcessGroup: 1, Identity: "123:1:1", ProfileDirectory: "/private/profile"}, {PID: 123, ProcessGroup: 123, Identity: "other", ProfileDirectory: "/private/profile"}} {
		if _, err := VerifyBrowserCleanup(context.Background(), o); err == nil {
			t.Fatal("incomplete ownership accepted")
		}
	}
}
func TestBrowserCleanupRefusesLiveProcessThenProvesAbsence(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS adapter")
	}
	cmd := exec.Command("/bin/sleep", "30")
	setTestProcessGroup(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	identity, live, err := processIdentity(cmd.Process.Pid)
	if err != nil || !live {
		t.Fatal(err)
	}
	o := &BrowserOwnership{Controllers: []OwnedProcess{{PID: cmd.Process.Pid, Identity: identity}}, PID: cmd.Process.Pid, ProcessGroup: cmd.Process.Pid, Identity: identity, ProfileDirectory: filepath.Join(t.TempDir(), "profile")}
	if _, err = VerifyBrowserCleanup(context.Background(), o); err == nil || !strings.Contains(err.Error(), "still running") {
		t.Fatal("live process was cleared", err)
	}
	cmd.Process.Kill()
	cmd.Wait()
	proof, err := VerifyBrowserCleanup(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if proof["method"] != BrowserCleanupMethod || proof["original_process_absent"] != true || proof["profile_fingerprint"] == "" {
		t.Fatal(proof)
	}
}
