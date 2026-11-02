//go:build darwin

package cua

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestHostProbeCancellationEndsOwnedWrapperChild(t *testing.T) {
	dir := t.TempDir()
	binary := filepath.Join(dir, "wrapper")
	pidfile := filepath.Join(dir, "child")
	if err := os.WriteFile(binary, []byte("#!/bin/sh\nsleep 100 &\necho $! > '"+pidfile+"'\nwait\n"), 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := hostCommand(ctx, binary, "--version"); done <- err }()
	var child int
	for i := 0; i < 100; i++ {
		raw, _ := os.ReadFile(pidfile)
		child, _ = strconv.Atoi(strings.TrimSpace(string(raw)))
		if child > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if child == 0 {
		t.Fatal("wrapper child did not start")
	}
	defer syscall.Kill(child, syscall.SIGKILL)
	cancel()
	if err := <-done; err == nil {
		t.Fatal("cancel succeeded")
	}
	for i := 0; i < 100; i++ {
		if syscall.Kill(child, 0) == syscall.ESRCH {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("probe left child process alive")
}
