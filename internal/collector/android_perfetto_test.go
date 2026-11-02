package collector

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

func perfettoFixture(t *testing.T) (*AndroidPerfetto, perfettoFrame, map[string]any) {
	t.Helper()
	store, err := evidence.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	c := &AndroidPerfetto{Store: store, Scope: Scope{AccountID: "a", RunID: "run", EnvironmentID: "env", ProcessID: 999}, Package: "com.android.settings", Binding: map[string]any{"serial": "emulator-5554", "boot_id": "boot"}, Seconds: 30, coverage: evidence.Coverage{Modules: map[string]string{}, Missing: map[string]uint64{}}, checksum: sha256.New()}
	raw := []byte("private binary trace")
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])
	chunk := perfettoFrame{Kind: "chunk", Index: 0, Total: 1, Digest: digest, Data: base64.StdEncoding.EncodeToString(raw)}
	report := map[string]any{"package": c.Package, "boot_id": "boot", "serial": "emulator-5554", "trace_sha256": digest, "trace_bytes": len(raw), "total_app_slices": 2, "omitted_app_slices": 1, "ended_by": "stop_requested", "processes": []any{map[string]any{"pid": 42, "upid": 9, "cmdline": c.Package}}, "slices": []any{map[string]any{"pid": 42, "tid": 43, "upid": 9, "ts": "9007199254740993", "dur": "-1", "name": "private slice name"}}, "diagnostics": []any{map[string]any{"name": "lost_packets", "severity": "error", "value": 3}}}
	return c, chunk, report
}
func reportFrame(t *testing.T, r map[string]any) perfettoFrame {
	t.Helper()
	raw, e := json.Marshal(r)
	if e != nil {
		t.Fatal(e)
	}
	return perfettoFrame{Kind: "report", Report: raw}
}
func TestPerfettoProtectedScopeAndCoverage(t *testing.T) {
	c, chunk, r := perfettoFixture(t)
	for _, f := range []perfettoFrame{chunk, reportFrame(t, r), {Kind: "complete"}} {
		if e := c.record(f); e != nil {
			t.Fatal(e)
		}
	}
	events := evidenceRows(t, c.Store, "a", evidence.Query{RunID: "run"})
	if len(events) != 2 {
		t.Fatal(events)
	}
	metadata, _ := json.Marshal(events)
	if strings.Contains(string(metadata), "private") {
		t.Fatal("raw content leaked")
	}
	for _, ev := range events {
		if ev.ProcessID != 999 || ev.SessionID != "boot" || ev.TargetID != "emulator-5554" || len(ev.Links) != 0 || ev.Clock.UncertaintyMS != -1 {
			t.Fatal(ev)
		}
		raw, e := c.Store.Raw("a", "run", ev.Artifact)
		if e != nil || !strings.Contains(string(raw), "private") {
			t.Fatal("missing protected content", e)
		}
		if _, e = c.Store.Raw("foreign", "run", ev.Artifact); e == nil {
			t.Fatal("cross account raw access")
		}
	}
	if c.coverage.Missing["app_slice_budget"] != 1 || c.coverage.Missing["unfinished_app_slices"] != 1 || c.coverage.Missing["reported_trace_diagnostics"] != 3 || c.coverage.Modules["android-perfetto"] != "recorded bounded window" {
		t.Fatal(c.coverage)
	}
	if c.record(chunk) == nil {
		t.Fatal("data after complete accepted")
	}
}
func TestPerfettoRefusesBrokenEvidence(t *testing.T) {
	for _, name := range []string{"checksum", "foreign boot", "foreign package", "foreign process", "foreign thread", "count", "completion", "chunk order", "chunk total", "oversized", "diagnostic overflow"} {
		t.Run(name, func(t *testing.T) {
			c, chunk, r := perfettoFixture(t)
			switch name {
			case "completion":
				if c.record(perfettoFrame{Kind: "complete"}) == nil {
					t.Fatal("false completion")
				}
				return
			case "chunk order":
				chunk.Index = 1
			case "chunk total":
				chunk.Total = 0
			case "oversized":
				chunk.Data = base64.StdEncoding.EncodeToString(make([]byte, (2<<20)+1))
			}
			e := c.record(chunk)
			if name == "chunk order" || name == "chunk total" || name == "oversized" {
				if e == nil {
					t.Fatal("bad chunk admitted")
				}
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			switch name {
			case "checksum":
				c.checksum.Write([]byte("tamper"))
			case "foreign boot":
				r["boot_id"] = "foreign"
			case "foreign package":
				r["package"] = "org.foreign"
			case "foreign process":
				r["processes"].([]any)[0].(map[string]any)["cmdline"] = "org.foreign"
			case "foreign thread":
				r["slices"].([]any)[0].(map[string]any)["upid"] = 10
			case "count":
				r["total_app_slices"] = 0
			case "diagnostic overflow":
				r["diagnostics"] = []any{map[string]any{"value": ^uint64(0)}, map[string]any{"value": 1}}
			}
			if c.record(reportFrame(t, r)) == nil {
				t.Fatal("broken report admitted")
			}
		})
	}
}
func TestPerfettoHelperDrainAndIncompleteExit(t *testing.T) {
	python, e := exec.LookPath("python3")
	if e != nil {
		t.Skip("Python required")
	}
	for _, complete := range []bool{true, false} {
		c, chunk, r := perfettoFixture(t)
		frames := []perfettoFrame{chunk, reportFrame(t, r), {Kind: "complete"}}
		raw, _ := json.Marshal(frames)
		source := "import json,sys\njson.loads(sys.stdin.readline())\nprint(json.dumps({'kind':'ready'}),flush=True)\nsys.stdin.read()\n"
		if complete {
			source += "for row in json.loads(" + strconvQuote(string(raw)) + "): print(json.dumps(row),flush=True)\n"
		}
		path := filepath.Join(t.TempDir(), "helper.py")
		if e = os.WriteFile(path, []byte(source), 0600); e != nil {
			t.Fatal(e)
		}
		c.Python = python
		c.Helper = path
		if e = c.Start(context.Background()); e != nil {
			t.Fatal(e)
		}
		coverage, e := c.Stop()
		if (e == nil) != complete {
			t.Fatal("wrong terminal status", complete, e)
		}
		select {
		case <-c.Done():
		default:
			t.Fatal("helper not joined")
		}
		if complete && coverage.Events != 2 {
			t.Fatal(coverage)
		}
		if !complete && coverage.Missing["capture_failed"] != 1 {
			t.Fatal(coverage)
		}
	}
}
func strconvQuote(s string) string { raw, _ := json.Marshal(s); return string(raw) }
func TestPerfettoFailedStartRemainsFailed(t *testing.T) {
	c, _, _ := perfettoFixture(t)
	c.Python = filepath.Join(t.TempDir(), "missing")
	if c.Start(context.Background()) == nil {
		t.Fatal("missing interpreter succeeded")
	}
	coverage, e := c.Stop()
	if e == nil || coverage.Modules["android-perfetto"] != "failed" {
		t.Fatal(coverage, e)
	}
}
