//go:build darwin

package cua

import (
	"os/exec"
	"testing"
)

func TestKernelProcessIdentityDistinguishesLiveAndExitedChild(t *testing.T) {
	cmd := exec.Command("/bin/sleep", "10")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	id, live, err := processIdentity(cmd.Process.Pid)
	if err != nil || !live || id == "" {
		t.Fatal(id, live, err)
	}
	again, live, err := processIdentity(cmd.Process.Pid)
	if err != nil || !live || again != id {
		t.Fatal("unstable process identity")
	}
	cmd.Process.Kill()
	cmd.Wait()
	_, live, err = processIdentity(cmd.Process.Pid)
	if err != nil || live {
		t.Fatal("exited child considered live", err)
	}
}
