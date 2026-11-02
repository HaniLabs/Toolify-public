//go:build darwin

package cua

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func fakeNative(t *testing.T, mode string, checkpoints ...func(NativeCheckpoint) error) (*Native, error) {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("Python needed")
	}
	dir := t.TempDir()
	socketDir, e := os.MkdirTemp("", "wf-native-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(socketDir) })
	socket := filepath.Join(socketDir, "s")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(io.Discard, c) }()
		}
	}()
	_, snapshot, images := nativeTestSnapshot()
	snapshot.PID = os.Getpid()
	raw, _ := json.Marshal(snapshot)
	marker := filepath.Join(dir, "tool")
	binary := filepath.Join(dir, "driver")
	source := "#!" + python + `\n`
	source = "#!" + python + "\n" + `import json,sys,pathlib,time
snapshot=json.loads(` + strconv.Quote(string(raw)) + `)
for line in sys.stdin:
 r=json.loads(line);params=r.get('params',{});name=params.get('name');args=params.get('arguments',{})
 if r['method']=='initialize':result={'serverInfo':{'name':'cua-driver','version':'0.37.0'}}
 else:
  pathlib.Path(` + strconv.Quote(marker) + `).touch()
  value={}
  if name=='check_permissions':value={'accessibility':True,'screen_recording':True,'source':{'attribution':'driver-daemon','bundle_id':'com.trycua.driver','pid':snapshot['pid'] if ` + strconv.Quote(mode) + `!='wrong-daemon' else snapshot['pid']+1}}
  if name=='list_windows':value={'windows':[{'pid':snapshot['pid'],'window_id':10,'title':'Catalog'}]}
  if name=='list_apps':value={'apps':[{'pid':snapshot['pid'],'bundle_id':'org.example.Catalog' if ` + strconv.Quote(mode) + `!='wrong-bundle' else 'foreign.app','running':True}]}
  if name=='get_window_state':value=snapshot
  if name=='set_value':
   if ` + strconv.Quote(mode) + `=='delay':time.sleep(5)
   value={'effect':'confirmed'}
  if name=='click':value={'effect':'unverifiable'}
  if name=='end_session':value={'session':args['session'],'active':` + strconv.Quote(mode) + `=='missing-end'}
  result={'structuredContent':value,'content':[]}
  if name=='get_window_state':result['content']=[{'type':'image','mimeType':'image/png','data':` + strconv.Quote(images[0].Data) + `}]
 print(json.dumps({'jsonrpc':'2.0','id':r['id'],'result':result}),flush=True)
`
	if err = os.WriteFile(binary, []byte(source), 0700); err != nil {
		t.Fatal(err)
	}
	var checkpoint func(NativeCheckpoint) error
	if len(checkpoints) > 0 {
		checkpoint = func(cp NativeCheckpoint) error {
			if cp.Phase == "prepared" || cp.Phase == "dispatch-enabled" {
				if _, e := os.Stat(marker); !os.IsNotExist(e) {
					t.Fatal("tool sent before durable dispatch checkpoint")
				}
			}
			return checkpoints[0](cp)
		}
	}
	n, err := startNativeWithCheckpointIn(context.Background(), binary, socket, "workflow-native-0123456789abcdef", NativeTarget{BundleID: "org.example.Catalog", WindowTitle: "Catalog"}, func(o NativeOwnership) error {
		if _, e := os.Stat(marker); !os.IsNotExist(e) {
			t.Fatal("tool called before checkpoint")
		}
		if o.Client.Identity == "" || o.ProcessGroup != o.Client.PID || o.Daemon.PID != os.Getpid() || o.Daemon.Identity == "" {
			t.Fatal(o)
		}
		if mode == "checkpoint" {
			return errors.New("checkpoint failed")
		}
		if checkpoint != nil {
			return checkpoint(NativeCheckpoint{Version: 1, Ownership: o, Phase: "prepared", UpdatedAt: time.Now().UTC(), NoToolsDispatched: true})
		}
		return nil
	}, checkpoint, filepath.Join(dir, "lease"))
	if mode == "checkpoint" {
		if _, e := os.Stat(marker); !os.IsNotExist(e) {
			t.Fatal("session tool called after failed checkpoint")
		}
	}
	return n, err
}

func TestTrackedNativeClosureCheckpointPrecedesFenceRemoval(t *testing.T) {
	var n *Native
	var phases []string
	var latest NativeCheckpoint
	var err error
	n, err = fakeNative(t, "", func(cp NativeCheckpoint) error {
		if cp.Validate() != nil {
			t.Fatal(cp)
		}
		if cp.Phase == "closed" {
			if e := verifyNativeProxyExit(cp.Ownership); e != nil {
				t.Fatal("closure checkpoint before proxy exit", e)
			}
			if _, e := os.Stat(n.fence); e != nil {
				t.Fatal("fence removed before closure checkpoint", e)
			}
		}
		phases = append(phases, cp.Phase)
		latest = cp
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = n.Close(); err != nil {
		t.Fatal(err)
	}
	if len(phases) != 3 || phases[0] != "prepared" || phases[1] != "dispatch-enabled" || phases[2] != "closed" || !latest.SessionEndAcknowledged || latest.NoToolsDispatched {
		t.Fatal(phases, latest)
	}
	proof, err := recoverNativeCheckpointIn(context.Background(), n.Ownership, &latest, nil, func(NativeCleanupProof) error { return nil }, filepath.Dir(n.fence))
	if err != nil || proof.OriginalDaemonGone || !proof.SessionEndAcknowledged || proof.Basis != "durable-session-end-acknowledgement" {
		t.Fatal(proof, err)
	}
}

func TestTrackedNativeCheckpointFailuresCannotAdmitDispatchOrDropFence(t *testing.T) {
	var latest NativeCheckpoint
	n, err := fakeNative(t, "", func(cp NativeCheckpoint) error {
		if cp.Phase == "dispatch-enabled" {
			return errors.New("dispatch checkpoint failed")
		}
		latest = cp
		return nil
	})
	if n != nil || err == nil || latest.Phase != "closed" || !latest.NoToolsDispatched || latest.SessionEndAcknowledged {
		t.Fatal(n, err, latest)
	}
	n, err = fakeNative(t, "", func(cp NativeCheckpoint) error {
		if cp.Phase == "closed" {
			return errors.New("closure checkpoint failed")
		}
		latest = cp
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var uncertain *NativeCleanupError
	if err = n.Close(); !errors.As(err, &uncertain) {
		t.Fatal("failed durable closure was accepted", err)
	}
	if _, err = os.Stat(n.fence); err != nil {
		t.Fatal("failed closure lost fence", err)
	}
	if latest.Phase != "dispatch-enabled" {
		t.Fatal(latest)
	}
	if _, err = recoverNativeCheckpointIn(context.Background(), n.Ownership, &latest, nil, func(NativeCleanupProof) error { t.Fatal("live daemon admitted without closure evidence"); return nil }, filepath.Dir(n.fence)); err == nil {
		t.Fatal("unsafe recovery")
	}
}
func TestNativeDaemonBindingCheckpointAndSessionDrain(t *testing.T) {
	n, err := fakeNative(t, "")
	if err != nil {
		t.Fatal(err)
	}
	receipt, e := n.Act(context.Background(), n.last.ID, n.last.Nodes[1].Token, "press", "")
	if e != nil || !receipt.Dispatched || receipt.OutcomeVerified || receipt.Effect != "unverifiable" || n.last.ID != "" {
		t.Fatal(receipt, e)
	}
	if err = n.Close(); err != nil {
		t.Fatal(err)
	}
	if err = n.Close(); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"wrong-bundle", "wrong-daemon", "checkpoint"} {
		if n, err = fakeNative(t, mode); err == nil || n != nil {
			t.Fatal(mode, n, err)
		}
	}
	n, err = fakeNative(t, "missing-end")
	if err != nil {
		t.Fatal(err)
	}
	var uncertain *NativeCleanupError
	if err = n.Close(); !errors.As(err, &uncertain) {
		t.Fatal("missing session acknowledgement admitted", err)
	}
	if _, err = os.Stat(n.fence); err != nil {
		t.Fatal("missing persistent uncertainty fence", err)
	}
	if another, e := startNativeIn(context.Background(), "unused", n.Ownership.Socket, "workflow-native-abcdef0123456789", NativeTarget{BundleID: "org.example.Catalog", WindowTitle: "Catalog"}, func(NativeOwnership) error { t.Fatal("fenced start launched proxy"); return nil }, filepath.Dir(n.fence)); e == nil || another != nil {
		t.Fatal("pending native session admitted")
	}

}

func TestNativeEndpointLossFencesFurtherCalls(t *testing.T) {
	n, err := fakeNative(t, "")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(n.Ownership.Socket); err != nil {
		t.Fatal(err)
	}
	if _, _, err = n.Observe(context.Background()); err == nil {
		t.Fatal("lost endpoint accepted")
	}
	if n.uncertain == nil {
		t.Fatal("lost endpoint did not fence calls")
	}
	var cleanup *NativeCleanupError
	if err = n.Close(); !errors.As(err, &cleanup) {
		t.Fatal("lost daemon cleanup accepted", err)
	}
	if _, err = os.Stat(n.fence); err != nil {
		t.Fatal("uncertain fence lost", err)
	}
}
func TestNativeCanceledCallJoinsPrivateProxy(t *testing.T) {
	n, err := fakeNative(t, "delay")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = n.Act(ctx, n.last.ID, n.last.Nodes[1].Token, "set_value", "x")
	if err == nil || time.Since(start) > 3*time.Second {
		t.Fatal("canceled call did not join", err)
	}
	var uncertain *NativeCleanupError
	if err = n.Close(); !errors.As(err, &uncertain) {
		t.Fatal("canceled daemon operation not fenced", err)
	}
	if err = verifyNativeProxyExit(n.Ownership); err != nil {
		t.Fatal(err)
	}
}
