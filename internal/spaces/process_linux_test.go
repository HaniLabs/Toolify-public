//go:build linux

package spaces

import (
	"context"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestLinuxProcessStatBirthAndName(t *testing.T) {
	raw := "42 (name ) with spaces) S 1 42 42 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 999 0\n"
	p, err := parseHostProcess([]byte(raw), 42)
	if err != nil || !p.live || p.start != "999" || p.group != 42 {
		t.Fatal(p, err)
	}
	for _, bad := range []string{strings.Replace(raw, "42 (", "43 (", 1), strings.Replace(raw, "999", "bad", 1), "42 (truncated) S 1", strings.Replace(raw, "S 1 42", "S 1 -1", 1)} {
		if _, err := parseHostProcess([]byte(bad), 42); err == nil {
			t.Fatal("invalid proc stat accepted")
		}
	}
	z, err := parseHostProcess([]byte(strings.Replace(raw, ") S ", ") Z ", 1)), 42)
	if err != nil || z.live {
		t.Fatal("zombie counted live", err)
	}
}

func TestLinuxIdentityAndPIDReuseRemainFenced(t *testing.T) {
	root := t.TempDir()
	cfg := Config{Binary: "/bin/sleep", Home: root, StateDir: root}
	target := Target{Name: "direct:127.0.0.1:4321", WindowTitle: "Form"}
	cmd := exec.Command("/bin/sleep", "60")
	configureClientProcess(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	o, err := clientOwnership(cmd, cfg, target)
	if err != nil {
		t.Fatal(err)
	}
	boot, err := hostBootID()
	if err != nil || !strings.HasPrefix(o.Identity, strconv.Itoa(cmd.Process.Pid)+":"+boot+":") || o.HostOS != "linux" {
		t.Fatal(o, err)
	}
	// A mismatching birth identity must not hide a currently occupied group.
	o.Identity = strconv.Itoa(cmd.Process.Pid) + ":" + boot + ":1"
	if err := checkHostCleanup(context.Background(), o); err == nil || !strings.Contains(err.Error(), "group is still running") {
		t.Fatal("PID mismatch bypassed group fence", err)
	}
	self, live, err := hostClientIdentity(os.Getpid())
	if err != nil || !live || self == "" {
		t.Fatal("current process not attested", err)
	}
}

func TestLinuxUnreapedGroupRetainsFence(t *testing.T) {
	root := t.TempDir()
	cfg := Config{Binary: "/bin/sh", Home: root, StateDir: root}
	target := Target{Name: "local:test", WindowTitle: "Form"}
	cmd := exec.Command("/bin/sh", "-c", "read line")
	configureClientProcess(cmd)
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { in.Close(); cmd.Process.Kill(); cmd.Wait() }()
	o, err := clientOwnership(cmd, cfg, target)
	if err != nil {
		t.Fatal(err)
	}
	in.Close()
	for i := 0; ; i++ {
		p, err := readHostProcess(cmd.Process.Pid, true)
		if err != nil {
			t.Fatal(err)
		}
		if !p.live {
			break
		}
		if i == 1000 {
			t.Fatal("child did not exit")
		}
		time.Sleep(time.Millisecond)
	}
	if _, err := VerifyCleanup(context.Background(), cfg, target, o); err == nil || !strings.Contains(err.Error(), "group is still running or unavailable") {
		t.Fatal("kernel group presence ignored after inventory found no live member", err)
	}
	cmd.Wait() // Reap the last member, allowing the kernel to remove the group.
	guard, err := VerifyCleanup(context.Background(), cfg, target, o)
	if err != nil {
		t.Fatal(err)
	}
	guard.Close()
}
