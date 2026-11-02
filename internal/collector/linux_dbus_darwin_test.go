//go:build darwin

package collector

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/spaces"
)

func dbusFixture(t *testing.T, final bool) (*LinuxDBus, string) {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("Python required")
	}
	dir := t.TempDir()
	binary := filepath.Join(dir, "cua-fixture")
	marker := filepath.Join(dir, "binding-received")
	source := "#!" + python + "\nimport json,sys,pathlib\nline=sys.stdin.readline()\nif not line:sys.exit(0)\npathlib.Path(" + strconv.Quote(marker) + ").write_text(line)\nb=json.loads(line)\nprint(json.dumps({'kind':'ready','bus_id':'" + strings.Repeat("a", 32) + "','pid':b['process_id'],'start_ticks':b['process_start'],'names':[':1.2']}),flush=True)\nfor i in range(600):\n print(json.dumps({'kind':'message','bus_id':'" + strings.Repeat("a", 32) + "','pid':42,'start_ticks':'123','epoch':1792680000,'type':'signal','sender':':1.2','serial':i+1,'raw':'{}'}),flush=True)\nsys.stdin.read()\n"
	if final {
		source += "print(json.dumps({'kind':'coverage','missing':{'guest_queue_full':7},'failed':False}),flush=True)\n"
	}
	if err = os.WriteFile(binary, []byte(source), 0700); err != nil {
		t.Fatal(err)
	}
	store, err := evidence.New(filepath.Join(dir, "evidence"))
	if err != nil {
		t.Fatal(err)
	}
	c := &LinuxDBus{Store: store, Scope: Scope{RunID: "run", AccountID: "a", EnvironmentID: "env", ProcessID: 42}, Binding: spaces.Binding{ProcessID: 42, ProcessStart: "123", BootID: "boot", Space: "local:test"}, Config: spaces.Config{Binary: binary, Home: dir, StateDir: dir}, Target: spaces.Target{Name: "local:test", WindowTitle: "Form"}}
	c.OnOwnership = func(o *spaces.Ownership) error {
		if o.PID <= 1 || o.ProcessGroup != o.PID || o.Identity == "" {
			t.Fatal(o)
		}
		if _, err := os.Stat(marker); !os.IsNotExist(err) {
			t.Fatal("guest binding preceded durable checkpoint")
		}
		return nil
	}
	return c, marker
}
func TestDBusDrainsAndReportsOmissions(t *testing.T) {
	c, _ := dbusFixture(t, true)
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	coverage, err := c.Stop()
	if err != nil {
		t.Fatal(err)
	}
	if coverage.Events+int(coverage.Missing["host_queue_full"]) != 601 || coverage.Missing["guest_queue_full"] != 7 || coverage.Dropped != int(coverage.Missing["host_queue_full"])+7 {
		t.Fatal("unaccounted loss", coverage)
	}
	select {
	case <-c.Done():
	default:
		t.Fatal("not joined")
	}
}
func TestDBusMissingCoverageFails(t *testing.T) {
	c, _ := dbusFixture(t, false)
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	coverage, err := c.Stop()
	var uncertain *spaces.CleanupError
	if !errors.As(err, &uncertain) || coverage.Missing["missing_final_coverage"] != 1 {
		t.Fatal(coverage, err)
	}
}
func TestDBusCheckpointFailureSendsNoGuestBinding(t *testing.T) {
	c, marker := dbusFixture(t, true)
	checkpoint := errors.New("checkpoint failed")
	c.OnOwnership = func(*spaces.Ownership) error { return checkpoint }
	if err := c.Start(context.Background()); !errors.Is(err, checkpoint) {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("guest observation started without persisted ownership")
	}
	if err := spaces.VerifyObserverExit(context.Background(), c.owned); err != nil {
		t.Fatal("client remained alive", err)
	}
}
