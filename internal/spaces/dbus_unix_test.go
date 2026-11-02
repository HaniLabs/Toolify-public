//go:build darwin || linux

package spaces

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func testDBus(t *testing.T, mode string) (*DBusClient, error) {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("Python required")
	}
	root := t.TempDir()
	binary := filepath.Join(root, "cua")
	marker := filepath.Join(root, "started")
	src := "#!" + python + ` 
import json,sys,pathlib,os,time
line=sys.stdin.readline()
if not line:sys.exit(0)
pathlib.Path(` + strconv.Quote(marker) + `).touch()
b=json.loads(line)['binding']
ready={'kind':'ready','bus_id':'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','owner':':1.2','pid':b['process_id'],'start_ticks':b['process_start'],'helper_pid':os.getpid()}
print(json.dumps(ready),flush=True)
for line in sys.stdin:
 r=json.loads(line)
 if ` + strconv.Quote(mode) + `=='delay':time.sleep(.3)
 reply={**ready,'kind':'reply','id':r['id'],'result':{'value':r['value']},'epoch':time.time()}
 if ` + strconv.Quote(mode) + `=='wrong-owner':reply['owner']=':1.3'
 print(json.dumps(reply),flush=True)
if ` + strconv.Quote(mode) + `!='missing-final':print(json.dumps({'kind':'closed','failed':False}),flush=True)
`
	if err = os.WriteFile(binary, []byte(src), 0700); err != nil {
		t.Fatal(err)
	}
	method := DBusMethod{BusName: "org.example.Catalog", ObjectPath: "/Catalog", Interface: "org.example.Catalog", Member: "Lookup", ReadOnlyAssurance: "Owner confirms only catalog data are read.", MaxInputBytes: 20, MaxOutputBytes: 100, MaxCalls: 1}
	return StartDBus(context.Background(), Config{Binary: binary, Home: root, StateDir: root}, Target{Name: "local:test", WindowTitle: "Form"}, Binding{Space: "local:test", ProcessID: 42, ProcessStart: "10", BootID: strings.Repeat("a", 36)}, method, func(o *Ownership) error {
		if _, e := os.Stat(marker); !os.IsNotExist(e) {
			t.Fatal("guest received configuration before ownership checkpoint")
		}
		if o.PID <= 1 || o.ProcessGroup != o.PID || o.Identity == "" {
			t.Fatal(o)
		}
		if mode == "checkpoint" {
			return errors.New("checkpoint failure")
		}
		return nil
	})
}
func TestDBusStringContractBudgetAndDrain(t *testing.T) {
	c, err := testDBus(t, "")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for _, input := range []string{strings.Repeat("x", 21), "has\x00nul", string([]byte{0xff})} {
		if _, err = c.Call(context.Background(), input); err == nil {
			t.Fatal("invalid input admitted")
		}
	}
	reply, err := c.Call(context.Background(), "value")
	if err != nil || string(reply.Result) != `{"value": "value"}` {
		t.Fatal(reply, err)
	}
	if _, err = c.Call(context.Background(), "again"); err == nil {
		t.Fatal("call budget bypass")
	}
	if err = c.Close(); err != nil {
		t.Fatal(err)
	}
	if err = VerifyObserverExit(context.Background(), c.owned); err != nil {
		t.Fatal(err)
	}
}
func TestDBusRejectsWrongOwnerAndMissingDrain(t *testing.T) {
	c, err := testDBus(t, "wrong-owner")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.Call(context.Background(), "x"); err == nil {
		t.Fatal("owner replacement admitted")
	}
	c.Close()
	c, err = testDBus(t, "missing-final")
	if err != nil {
		t.Fatal(err)
	}
	var uncertain *CleanupError
	if err = c.Close(); !errors.As(err, &uncertain) {
		t.Fatal("missing final drain acknowledgement accepted", err)
	}
}
func TestDBusCancelJoinsAndCheckpointFailureNeverStartsGuest(t *testing.T) {
	if c, err := testDBus(t, "checkpoint"); err == nil || c != nil {
		t.Fatal("checkpoint failure bypassed", err)
	}
	c, err := testDBus(t, "delay")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err = c.Call(ctx, "x"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("canceled call returned result", err)
	}
	if err = VerifyObserverExit(context.Background(), c.owned); err != nil {
		t.Fatal("cancel returned before host exit", err)
	}
}
