//go:build linux

package cua

import (
	"context"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestLinuxProfileAndControllerGroupFence(t *testing.T) {
	ctx := context.Background()
	profile := t.TempDir() + "/profile"
	cmd := exec.Command("/bin/sh", "-c", "read line || exit 0", profile)
	configureSpacesProcess(cmd)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { stdin.Close(); cmd.Process.Kill(); cmd.Wait() }()
	pid := cmd.Process.Pid
	id, live, err := processIdentity(pid)
	if err != nil || !live || !validHostIdentity(pid, id) {
		t.Fatal(id, live, err)
	}
	_, group, err := processMetadata(ctx, pid)
	if err != nil || group != pid {
		t.Fatal(group, err)
	}
	command, err := processCommand(ctx, pid)
	if err != nil || !strings.Contains(string(command), profile) {
		t.Fatal(string(command), err)
	}
	// A profile-bearing process outside the recorded group must still fence reuse.
	if err = verifyProfileInventory(ctx, &BrowserOwnership{ProcessGroup: 0, ProfileDirectory: profile}); err == nil {
		t.Fatal("live profile accepted")
	}
	cp := &SpacesBrowserOwnership{Runtime: OwnedProcess{PID: pid, Identity: id}}
	if err = verifySpacesControllerGroups(cp); err == nil {
		t.Fatal("live controller accepted")
	}
	stdin.Close()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		_, live, err = processIdentity(pid)
		if err != nil {
			t.Fatal(err)
		}
		if !live {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if live {
		t.Fatal("process did not exit")
	}
	if err = verifySpacesControllerGroups(cp); err == nil {
		t.Fatal("unreaped group accepted")
	}
	if err = cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	if err = verifySpacesControllerGroups(cp); err != nil {
		t.Fatal(err)
	}
	if err = verifyProfileInventory(ctx, &BrowserOwnership{ProcessGroup: pid, ProfileDirectory: profile}); err != nil {
		t.Fatal(err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err = processCommand(canceled, pid); err == nil {
		t.Fatal("canceled observation accepted")
	}
}
