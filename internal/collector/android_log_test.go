package collector

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

func TestAndroidLogProtectsTextAndPreservesDeviceScope(t *testing.T) {
	store, err := evidence.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	c := AndroidLog{Store: store, Scope: Scope{AccountID: "a", RunID: "run", EnvironmentID: "env", ProcessID: 999}, Package: "com.android.settings", Binding: map[string]any{"serial": "emulator-5554", "boot_id": "boot"}, coverage: evidence.Coverage{Missing: map[string]uint64{}}}
	row := androidLogFrame{Action: "action-id", Kind: "log", PID: 42, TID: 43, StartTicks: "12345", Epoch: 1792650000, Raw: "private-log-secret", Priority: "I", Received: time.Now().UTC()}
	c.record(row)
	events := evidenceRows(t, store, "a", evidence.Query{RunID: "run", ProcessID: 42})
	if len(events) != 1 {
		t.Fatal(events)
	}
	ev := events[0]
	if len(ev.Links) != 1 || ev.Links[0].Status != "inferred" || ev.Links[0].ActionID != "action-id" {
		t.Fatal("lost inferred-only action link", ev)
	}
	if ev.ThreadID != 43 || ev.SessionID != "boot" || ev.TargetID != "emulator-5554" || ev.Data["pid_namespace"] != "Android device" || ev.Clock.UncertaintyMS != -1 {
		t.Fatal(ev)
	}
	if strings.Contains(ev.Data["redaction"].(string), row.Raw) {
		t.Fatal("plaintext in metadata")
	}
	raw, err := store.Raw("a", "run", ev.Artifact)
	if err != nil || string(raw) != row.Raw {
		t.Fatal("protected text lost", err)
	}
	if _, err = store.Raw("b", "run", ev.Artifact); err == nil {
		t.Fatal("cross account artifact access")
	}
	row.PID = 0
	c.record(row)
	if c.coverage.Dropped != 1 {
		t.Fatal("missing scope admitted")
	}
	row.PID = 42
	c.bytes = 8 << 20
	c.record(row)
	if c.coverage.Missing["capture_log_budget"] != 1 || len(evidenceRows(t, store, "a", evidence.Query{})) != 1 {
		t.Fatal("budget bypass")
	}
}

func TestAndroidStreamDrainsAndReportsQueueOmissions(t *testing.T) {
	python, e := exec.LookPath("python3")
	if e != nil {
		t.Skip("Python required")
	}
	dir := t.TempDir()
	helper := filepath.Join(dir, "stream.py")
	source := `import json,sys
json.loads(sys.stdin.readline())
print(json.dumps({'kind':'ready'}),flush=True)
for i in range(1000):
 print(json.dumps({'kind':'log','pid':42,'tid':43,'epoch':1792650000.1,'start_ticks':'10','priority':'I','raw':'private-log-'+str(i)}),flush=True)
sys.stdin.read()
print(json.dumps({'kind':'coverage','missing':{'helper_queue_full':7},'failed':False}),flush=True)
`
	if e = os.WriteFile(helper, []byte(source), 0600); e != nil {
		t.Fatal(e)
	}
	store, e := evidence.New(filepath.Join(dir, "evidence"))
	if e != nil {
		t.Fatal(e)
	}
	c := AndroidLog{Python: python, Helper: helper, Store: store, Scope: Scope{AccountID: "a", RunID: "run", EnvironmentID: "env"}, Binding: map[string]any{"serial": "emulator-5554", "boot_id": "boot"}}
	if e = c.Start(context.Background()); e != nil {
		t.Fatal(e)
	}
	coverage, e := c.Stop()
	if e != nil {
		t.Fatal(e)
	}
	if coverage.Events+int(coverage.Missing["host_queue_full"]) != 1000 || coverage.Missing["helper_queue_full"] != 7 || coverage.Dropped != int(coverage.Missing["host_queue_full"])+7 {
		t.Fatal("lost drain or inaccurate omission counts", coverage)
	}
	select {
	case <-c.Done():
	default:
		t.Fatal("returned before helper joined")
	}
}
func TestAndroidStreamUnexpectedExitIsNotCleanCoverage(t *testing.T) {
	python, e := exec.LookPath("python3")
	if e != nil {
		t.Skip("Python required")
	}
	dir := t.TempDir()
	helper := filepath.Join(dir, "fail.py")
	if e = os.WriteFile(helper, []byte("import sys,json\njson.loads(sys.stdin.readline())\nprint(json.dumps({'kind':'ready'}),flush=True)\nsys.exit(1)\n"), 0600); e != nil {
		t.Fatal(e)
	}
	store, e := evidence.New(filepath.Join(dir, "evidence"))
	if e != nil {
		t.Fatal(e)
	}
	c := AndroidLog{Python: python, Helper: helper, Store: store, Scope: Scope{AccountID: "a", RunID: "run"}}
	c.Start(context.Background())
	coverage, e := c.Stop()
	if e == nil || coverage.Missing["missing_final_coverage"] != 1 {
		t.Fatal("unexpected exit claimed success", coverage, e)
	}
}

func TestAndroidStreamStartupFailureRemainsFailureAtStop(t *testing.T) {
	c := AndroidLog{Python: filepath.Join(t.TempDir(), "missing-python")}
	if e := c.Start(context.Background()); e == nil {
		t.Fatal("missing runtime succeeded")
	}
	coverage, e := c.Stop()
	if e == nil || coverage.Missing["startup_failed"] != 1 || coverage.Modules["android-logcat"] != "failed" {
		t.Fatal("startup error became successful coverage", coverage, e)
	}
}

func TestAndroidSelectedHelpersShareBudgetAndRejectUnselectedNames(t *testing.T) {
	store, err := evidence.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	c := AndroidLog{Store: store, Scope: Scope{AccountID: "a", RunID: "run", EnvironmentID: "env"}, Binding: map[string]any{"serial": "emulator-5554", "boot_id": "boot"}, Package: "org.example.app", Helpers: []string{"worker"}, coverage: evidence.Coverage{Missing: map[string]uint64{}}}
	row := androidLogFrame{Kind: "log", ProcessName: "org.example.app:worker", UID: 10123, PID: 42, TID: 43, StartTicks: "50", Epoch: 1792650000, Raw: "private worker text", Priority: "I", Received: time.Now().UTC()}
	c.record(row)
	events := evidenceRows(t, store, "a", evidence.Query{RunID: "run"})
	if len(events) != 1 || events[0].Data["process_role"] != "selected-private-helper" || events[0].Data["uid"] != float64(10123) {
		t.Fatal(events)
	}
	for _, name := range []string{"", "org.example.other", "org.example.app:worker2"} {
		bad := row
		bad.ProcessName = name
		c.record(bad)
	}
	bad := row
	bad.UID = 1000
	c.record(bad)
	if c.coverage.Missing["invalid_selected_process"] != 4 {
		t.Fatal(c.coverage)
	}
	c.bytes = 8 << 20
	row.ProcessName = c.Package
	c.record(row)
	if c.coverage.Missing["capture_log_budget"] != 1 || len(evidenceRows(t, store, "a", evidence.Query{})) != 1 {
		t.Fatal("per-process budget bypass", c.coverage)
	}
}
