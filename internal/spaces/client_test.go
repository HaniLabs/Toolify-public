package spaces

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/gofrs/flock"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTargetAndIdentityFailClosed(t *testing.T) {
	for _, target := range []Target{{"host", "x"}, {"direct:example.com:3211", "x"}, {"local:../x", "x"}, {"local:x", ""}, {"local:x", "x\n"}} {
		if target.Validate() == nil {
			t.Fatalf("invalid target admitted: %+v", target)
		}
	}
	valid := Target{"local:test-space", "CUA Fixture Form"}
	if err := valid.Validate(); err != nil {
		t.Fatal(err)
	}
	// Process names can contain spaces and parentheses; field 22 is starttime.
	fields := []string{"S", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16", "17", "18", "999", "20"}
	raw := "Linux\n826bb8c9-3e41-4220-8371-33a2ed7cfe66\n42 (name ) with spaces) " + strings.Join(fields, " ") + "\n[exit 0]"
	boot, start, err := parseIdentity([]byte(raw), 42)
	if err != nil || start != "999" || boot == "" {
		t.Fatal(boot, start, err)
	}
	for _, bad := range []string{strings.Replace(raw, "Linux", "Darwin", 1), strings.Replace(raw, "[exit 0]", "[exit 1]", 1), strings.Replace(raw, "42 (", "43 (", 1), strings.Replace(raw, "999", "bad", 1), raw + "\nextra"} {
		if _, _, err := parseIdentity([]byte(bad), 42); err == nil {
			t.Fatal("unattested identity accepted")
		}
	}
}
func TestOneUseSnapshotAndArgumentAuthority(t *testing.T) {
	for _, tc := range []struct{ snapshot, ref, action, value string }{{"stale", "n", "press", ""}, {"fresh", "other", "press", ""}, {"fresh", "n", "execute", ""}, {"fresh", "n", "press", "ignored"}, {"fresh", "n", "set_value", strings.Repeat("x", 4097)}} {
		c := &Client{last: Snapshot{ID: "fresh", Nodes: []Node{{ID: "n"}}}}
		if err := c.Act(context.Background(), tc.snapshot, tc.ref, tc.action, tc.value); err == nil {
			t.Fatal("invalid action admitted", tc)
		}
		if c.last.ID != "" {
			t.Fatal("rejected attempted action retained usable refs")
		}
	}
}
func TestNativeOutputBoundCannotBypassViaReaderFrom(t *testing.T) {
	b := &boundedBuffer{limit: 16}
	n, err := io.Copy(b, bytes.NewBufferString(strings.Repeat("x", 17)))
	if err == nil || n != 0 || len(b.data) != 0 {
		t.Fatal(fmt.Sprint(n, err, len(b.data)))
	}
}

func TestSpaceLeaseContentionAndFailedPreparationRelease(t *testing.T) {
	home := t.TempDir()
	cfg := Config{Binary: filepath.Join(home, "missing-cua"), Home: home, StateDir: home}
	target := Target{Name: "local:guest", WindowTitle: "Window"}
	dir := filepath.Join(home, "workflow-leases")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(target.Name))
	lock := flock.New(filepath.Join(dir, hex.EncodeToString(sum[:])+".lock"))
	held, err := lock.TryLock()
	if err != nil || !held {
		t.Fatal(err)
	}
	if _, err = Start(context.Background(), cfg, target); err == nil || !strings.Contains(err.Error(), "already leased") {
		t.Fatal("cross-service contention not refused", err)
	}
	if err = lock.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = Start(context.Background(), cfg, target); err == nil {
		t.Fatal("missing runtime succeeded")
	}
	lock = flock.New(filepath.Join(dir, hex.EncodeToString(sum[:])+".lock"))
	held, err = lock.TryLock()
	if err != nil || !held {
		t.Fatal("failed preparation leaked lease", err)
	}
	lock.Close()
}

func TestMCPTimeoutDrainsOnlyOwnedClient(t *testing.T) {
	if os.Getenv("WORKFLOW_SPACES_HANG_HELPER") == "1" {
		_, _ = io.Copy(io.Discard, os.Stdin)
		os.Exit(0)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestMCPTimeoutDrainsOnlyOwnedClient$")
	cmd.Env = append(os.Environ(), "WORKFLOW_SPACES_HANG_HELPER=1")
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	c := &Client{cmd: cmd, in: in, out: bufio.NewScanner(out), done: make(chan error, 1)}
	go func() { c.done <- cmd.Wait() }()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	started := time.Now()
	_, err = c.rpc(ctx, "tools/call", map[string]any{})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("timeout lost", err)
	}
	if c.Close() == nil {
		t.Fatal("forced client termination reported clean")
	}
	if time.Since(started) > 2*time.Second {
		t.Fatal("cancellation did not drain owned MCP client")
	}
	if cmd.ProcessState == nil {
		t.Fatal("owned helper not reaped")
	}
}
