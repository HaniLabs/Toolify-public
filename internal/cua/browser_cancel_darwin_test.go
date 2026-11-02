//go:build darwin

package cua

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func cancellationDriver(t *testing.T) (string, string) {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("Python unavailable")
	}
	dir := t.TempDir()
	binary := filepath.Join(dir, "driver")
	marker := filepath.Join(dir, "calls")
	source := "#!" + python + "\n" + `import json,sys,pathlib,subprocess,time
marker=pathlib.Path(` + strconv.Quote(marker) + `)
for line in sys.stdin:
 r=json.loads(line)
 if r['method']=='initialize':result={'serverInfo':{'version':'0.37.0'}}
 else:
  name=r['params']['name']
  with marker.open('a') as f:f.write(name+'\n')
  if name=='hang':
   child=subprocess.Popen([sys.executable,'-c','import time;time.sleep(30)'])
   marker.with_suffix('.child').write_text(str(child.pid))
   time.sleep(30)
  result={'structuredContent':{'ok':True},'content':[]}
 print(json.dumps({'jsonrpc':'2.0','id':r['id'],'result':result}),flush=True)
`
	if err = os.WriteFile(binary, []byte(source), 0700); err != nil {
		t.Fatal(err)
	}
	return binary, marker
}
func TestCanceledIdleDriverCanFinishCleanup(t *testing.T) {
	binary, marker := cancellationDriver(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c, err := Start(ctx, binary)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	cancel()
	if _, err = c.Call("end_session", map[string]any{"session": "owned"}); err != nil {
		t.Fatal("cleanup killed before end_session", err)
	}
	if err = c.Close(); err != nil {
		t.Fatal("clean EOF failed", err)
	}
	raw, _ := os.ReadFile(marker)
	if string(raw) != "end_session\n" {
		t.Fatal("cleanup was not dispatched")
	}
}
func TestCanceledHungDriverRetainsFailureAndKillsOwnedGroup(t *testing.T) {
	binary, marker := cancellationDriver(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c, err := Start(ctx, binary)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	done := make(chan error, 1)
	go func() { _, err := c.Call("hang", nil); done <- err }()
	childFile := strings.TrimSuffix(marker, filepath.Ext(marker)) + ".child"
	var child int
	for until := time.Now().Add(3 * time.Second); time.Now().Before(until); {
		raw, _ := os.ReadFile(childFile)
		child, _ = strconv.Atoi(string(raw))
		if child > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if child == 0 {
		t.Fatal("child did not start")
	}
	cancel()
	select {
	case err = <-done:
		if err == nil {
			t.Fatal("hung call falsely succeeded")
		}
	case <-time.After(8 * time.Second):
		t.Fatal("hung RPC was not interrupted")
	}
	if err = c.Close(); err == nil {
		t.Fatal("forced cleanup falsely reported clean")
	}
	_, live, err := processIdentity(child)
	if err != nil || live {
		t.Fatal("owned child survived forced termination", live, err)
	}
}
