package android

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestCancellationSettlesOwnedBridgeAndChild(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("measured process-group adapter is macOS")
	}
	python, e := exec.LookPath("python3")
	if e != nil {
		t.Skip("Python required for process lifecycle contract")
	}
	dir := t.TempDir()
	bridge := filepath.Join(dir, "bridge.py")
	marker := filepath.Join(dir, "cleanup")
	source := `import os,signal,subprocess,sys,time,json
child=None
def stop(*args):
 if child: child.terminate();child.wait(timeout=5)
 open(os.path.join(sys.argv[1],'cleanup'),'w').write('child-exited')
 sys.exit(0)
signal.signal(signal.SIGTERM,stop)
print(json.dumps({'result':{'lifecycle':'cancellation-ready-v1'}}),flush=True)
if sys.stdin.readline()!='{"start":true}\n':sys.exit(0)
child=subprocess.Popen(['sleep','60'])
open(os.path.join(sys.argv[1],'started'),'w').write('child-started')
while True: time.sleep(.05)
`
	if e = os.WriteFile(bridge, []byte(source), 0600); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	finished := make(chan error, 1)
	go func() {
		_, err := Start(ctx, python, bridge, dir, "unused")
		finished <- err
	}()
	// Wait for the owned child, rather than measuring Python cold-start speed.
	deadline := time.Now().Add(15 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(dir, "started")); err == nil {
			break
		}
		select {
		case err := <-finished:
			t.Fatalf("bridge exited before child readiness: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			cancel()
			select {
			case <-finished:
			case <-time.After(5 * time.Second):
			}
			t.Fatal("bridge never started its owned child")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case err := <-finished:
		if err == nil {
			t.Fatal("canceled startup succeeded")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cancellation did not settle promptly")
	}
	b, e := os.ReadFile(marker)
	if e != nil || string(b) != "child-exited" {
		t.Fatalf("owned child cleanup missing: %s %v", b, e)
	}
}

func TestCleanHostRefusalDoesNotBecomeCleanupFailure(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS adapter")
	}
	python, e := exec.LookPath("python3")
	if e != nil {
		t.Skip("Python required")
	}
	dir := t.TempDir()
	bridge := filepath.Join(dir, "refuse.py")
	source := "import json,time,sys\nprint(json.dumps({'error':'Local Android host is already leased'}),flush=True)\ntime.sleep(.15)\nsys.exit(75)\n"
	if e = os.WriteFile(bridge, []byte(source), 0600); e != nil {
		t.Fatal(e)
	}
	_, e = Start(context.Background(), python, bridge, dir, "unused")
	if e == nil {
		t.Fatal("host refusal succeeded")
	}
	var cleanup *CleanupError
	if errors.As(e, &cleanup) {
		t.Fatal("clean refusal marked uncertain", e)
	}
}

func TestCancellationBeforeHelperReadyStartsNoRuntime(t *testing.T) {
	python, e := exec.LookPath("python3")
	if e != nil {
		t.Skip("Python required")
	}
	dir := t.TempDir()
	bridge := filepath.Join(dir, "slow-ready.py")
	source := `import json,sys,time,os
time.sleep(.2)
print(json.dumps({'result':{'lifecycle':'cancellation-ready-v1'}}),flush=True)
if sys.stdin.readline() == '{"start":true}\n':open(os.path.join(sys.argv[1],'started'),'w').write('unexpected')
`
	if e = os.WriteFile(bridge, []byte(source), 0600); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, e = Start(ctx, python, bridge, dir, "unused")
	var cleanup *CleanupError
	if !errors.Is(e, context.DeadlineExceeded) || errors.As(e, &cleanup) {
		t.Fatal("early cancellation did not settle cleanly", e)
	}
	if _, e = os.Stat(filepath.Join(dir, "started")); !os.IsNotExist(e) {
		t.Fatal("runtime admitted after canceled bootstrap", e)
	}
}
