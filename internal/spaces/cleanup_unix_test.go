//go:build darwin || linux

package spaces

import (
	"bufio"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestCleanupRefusesLiveClientGroupAndContendedLease(t *testing.T) {
	root := t.TempDir()
	cfg := Config{Binary: "/bin/sh", Home: root, StateDir: root}
	target := Target{Name: "local:test", WindowTitle: "Form"}
	cfg, err := canonicalConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("/bin/sh", "-c", "sleep 60 & echo $!; wait")
	configureClientProcess(cmd)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	scan := bufio.NewScanner(out)
	if !scan.Scan() {
		t.Fatal("child unavailable")
	}
	child, err := strconv.Atoi(scan.Text())
	if err != nil {
		t.Fatal(err)
	}
	childID, live, err := hostClientIdentity(child)
	if err != nil || !live {
		t.Fatal(err)
	}
	killChild := func() {
		id, live, _ := hostClientIdentity(child)
		if live && id == childID {
			syscall.Kill(child, syscall.SIGKILL)
		}
	}
	defer killChild()
	ownership, err := clientOwnership(cmd, cfg, target)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = VerifyCleanup(context.Background(), cfg, target, ownership); err == nil || !strings.Contains(err.Error(), "client is still running") {
		t.Fatal("live client admitted", err)
	}
	cmd.Process.Kill()
	cmd.Wait()
	if _, err = VerifyCleanup(context.Background(), cfg, target, ownership); err == nil || !strings.Contains(err.Error(), "group is still running") {
		t.Fatal("orphan helper admitted", err)
	}
	killChild()
	// Wait through the kernel exit transition; no new process is started.
	for i := 0; i < 1000; i++ {
		_, live, _ = hostClientIdentity(child)
		if runtime.GOOS == "linux" && !live {
			// Linux cleanup also requires kernel group absence, including
			// waiting for init to reap the orphan's zombie.
			live = syscall.Kill(-ownership.ProcessGroup, 0) != syscall.ESRCH
		}
		if !live {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if live {
		t.Fatal("owned child still alive")
	}
	lease, err := acquireLease(cfg, target)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = VerifyCleanup(context.Background(), cfg, target, ownership); err == nil || !strings.Contains(err.Error(), "already leased") {
		t.Fatal("lease bypassed", err)
	}
	lease.Close()
	for _, mutate := range []func(*Ownership){func(o *Ownership) { o.HostOS = "unsupported" }, func(o *Ownership) { o.Identity = "invalid" }, func(o *Ownership) { o.Target.Name = "local:other" }, func(o *Ownership) { o.Home = "/other" }, func(o *Ownership) { o.ProcessGroup = 1 }, func(o *Ownership) { o.StateDir = "/other" }} {
		bad := *ownership
		mutate(&bad)
		if _, err = VerifyCleanup(context.Background(), cfg, target, &bad); err == nil {
			t.Fatal("mismatched scope accepted", bad)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err = VerifyCleanup(ctx, cfg, target, ownership); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation lost", err)
	}
	guard, err := VerifyCleanup(context.Background(), cfg, target, ownership)
	if err != nil {
		t.Fatal(err)
	}
	if guard.Proof["client_process_group_absent"] != true || guard.Proof["guest_untouched"] != true {
		t.Fatal(guard.Proof)
	}
	if _, err = acquireLease(cfg, target); err == nil {
		t.Fatal("proof did not retain lease")
	}
	guard.Close()
	lock, err := acquireLease(cfg, target)
	if err != nil {
		t.Fatal("proof leaked lease", err)
	}
	lock.Close()
	// Canonical home aliases cannot acquire another namespace.
	alias := filepath.Join(t.TempDir(), "alias")
	if err = os.Symlink(root, alias); err != nil {
		t.Fatal(err)
	}
	aliased := cfg
	aliased.Home = alias
	guard, err = VerifyCleanup(context.Background(), aliased, target, ownership)
	if err != nil {
		t.Fatal(err)
	}
	guard.Close()
}

func TestOwnershipCheckpointPrecedesMCPRequests(t *testing.T) {
	root := t.TempDir()
	binary := filepath.Join(root, "cua-fixture")
	marker := filepath.Join(root, "request-received")
	t.Setenv("WORKFLOW_SPACES_TEST_MARKER", marker)
	script := `#!/bin/sh
case "$1" in
 --version) printf '%s\n' 'cua 0.7.0' ;;
 sb) printf '%s\n' '{"id":"local:test","name":"test","kind":"vm","runtime":"qemu","state":"running"}' ;;
 doctor) printf '%s\n' '{"checks":[{"id":"driver.version","status":"pass","message":"linked cua-driver 0.38.0, image pins 0.38.0"}]}' ;;
 mcp) if read line; then printf '%s' "$line" > "$WORKFLOW_SPACES_TEST_MARKER"; fi ;;
esac
`
	if err := os.WriteFile(binary, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	checkpoint := errors.New("simulated durable checkpoint failure")
	seen := false
	_, err := StartTracked(context.Background(), Config{Binary: binary, Home: root, StateDir: root}, Target{Name: "local:test", WindowTitle: "Form"}, func(o *Ownership) error {
		seen = true
		if o.PID <= 1 || o.ProcessGroup != o.PID || o.Identity == "" || o.HostOS != runtime.GOOS {
			t.Fatal("missing live ownership", o)
		}
		if _, e := os.Stat(marker); !os.IsNotExist(e) {
			t.Fatal("MCP request preceded durable checkpoint")
		}
		return checkpoint
	})
	if !seen || !errors.Is(err, checkpoint) {
		t.Fatal("checkpoint not honored", err)
	}
	if _, err = os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("MCP request sent after checkpoint failed", err)
	}
}

func TestCleanupIncludesRecordedObserverGroups(t *testing.T) {
	root := t.TempDir()
	cfg, err := canonicalConfig(Config{Binary: "/bin/sleep", Home: root, StateDir: root})
	if err != nil {
		t.Fatal(err)
	}
	target := Target{Name: "local:test", WindowTitle: "Form"}
	start := func() (*exec.Cmd, *Ownership) {
		cmd := exec.Command("/bin/sleep", "60")
		configureClientProcess(cmd)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		o, err := clientOwnership(cmd, cfg, target)
		if err != nil {
			t.Fatal(err)
		}
		return cmd, o
	}
	client, owned := start()
	defer client.Process.Kill()
	observer, observed := start()
	defer observer.Process.Kill()
	owned.Observers = []ObserverOwnership{{PID: observed.PID, Identity: observed.Identity, ProcessGroup: observed.ProcessGroup}}
	client.Process.Kill()
	client.Wait()
	if _, err = VerifyCleanup(context.Background(), cfg, target, owned); err == nil {
		t.Fatal("live independent observer ignored")
	}
	observer.Process.Kill()
	observer.Wait()
	guard, err := VerifyCleanup(context.Background(), cfg, target, owned)
	if err != nil {
		t.Fatal(err)
	}
	defer guard.Close()
	if guard.Proof["observer_count"] != 1 || guard.Proof["observer_processes_absent"] != true {
		t.Fatal(guard.Proof)
	}
}
