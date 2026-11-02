package collector

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash"
	"io"
	"os/exec"
	"regexp"
	"strconv"
	"sync"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

// AndroidPerfetto records one bounded device-wide window. Decoded app rows and
// raw trace chunks remain protected; searchable events contain only metadata.
type AndroidPerfetto struct {
	Scope                   Scope
	Store                   *evidence.Store
	Python, Helper, Package string
	Binding                 map[string]any
	Seconds                 int
	mu                      sync.Mutex
	coverage                evidence.Coverage
	cmd                     *exec.Cmd
	input                   io.WriteCloser
	done                    chan struct{}
	once                    sync.Once
	err                     error
	final, reported         bool
	chunks, total, bytes    int
	digest                  string
	checksum                hash.Hash
}
type perfettoFrame struct {
	Kind   string          `json:"kind"`
	Index  int             `json:"index"`
	Total  int             `json:"total"`
	Digest string          `json:"trace_sha256"`
	Data   string          `json:"data"`
	Report json.RawMessage `json:"report"`
}
type perfettoReport struct {
	Package   string `json:"package"`
	Boot      string `json:"boot_id"`
	Serial    string `json:"serial"`
	Digest    string `json:"trace_sha256"`
	Bytes     int    `json:"trace_bytes"`
	Total     int    `json:"total_app_slices"`
	Omitted   int    `json:"omitted_app_slices"`
	EndedBy   string `json:"ended_by"`
	Processes []struct {
		PID     int    `json:"pid"`
		UPID    int    `json:"upid"`
		Cmdline string `json:"cmdline"`
	} `json:"processes"`
	Slices []struct {
		PID  int    `json:"pid"`
		TID  int    `json:"tid"`
		UPID int    `json:"upid"`
		TS   string `json:"ts"`
		Dur  string `json:"dur"`
		Name string `json:"name"`
	} `json:"slices"`
	Diagnostics []struct {
		Name     string `json:"name"`
		Severity string `json:"severity"`
		Value    uint64 `json:"value"`
	} `json:"diagnostics"`
}

var _ Collector = (*AndroidPerfetto)(nil)

func (c *AndroidPerfetto) Start(ctx context.Context) (startErr error) {
	defer func() {
		if startErr != nil {
			c.fail(startErr)
			c.mu.Lock()
			c.coverage.Modules["android-perfetto"] = "failed"
			c.mu.Unlock()
		}
	}()
	c.coverage = evidence.Coverage{Collector: "android-perfetto", Started: time.Now().UTC(), Modules: map[string]string{"android-perfetto": "recording bounded window"}, Missing: map[string]uint64{}, Limitations: []string{"one bounded ATrace window; later actions are outside coverage", "raw trace includes owned device-wide framework activity and process metadata; app report uses exact main-process cmdline", "source trace clock and snapshots retained; no host clock normalization or causal action association", "only emitted ATrace annotations are observed; no generic method arguments, decoded IPC or complete application semantics", "ring-buffer and parser diagnostics are reported; absence of reported loss is not proof of complete capture"}}
	c.checksum = sha256.New()
	boot, _ := c.Binding["boot_id"].(string)
	serial, _ := c.Binding["serial"].(string)
	if boot == "" || serial != "emulator-5554" || c.Store == nil || len(c.Package) > 200 || !regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$`).MatchString(c.Package) {
		return errors.New("invalid Perfetto scope")
	}
	if c.Seconds < 10 || c.Seconds > 120 || ctx.Err() != nil {
		return errors.New("Perfetto requires 10..120 seconds and active startup context")
	}
	c.cmd = exec.Command(c.Python, "-u", c.Helper)
	configureLogProcess(c.cmd)
	var err error
	c.input, err = c.cmd.StdinPipe()
	if err != nil {
		return err
	}
	out, err := c.cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err = c.cmd.Start(); err != nil {
		return err
	}
	c.done = make(chan struct{})
	ready := make(chan struct{})
	go func() {
		defer close(c.done)
		scan := bufio.NewScanner(out)
		scan.Buffer(make([]byte, 4096), 4<<20)
		admitted := false
		for scan.Scan() {
			var f perfettoFrame
			if json.Unmarshal(scan.Bytes(), &f) != nil {
				c.fail(errors.New("invalid Perfetto helper frame"))
				break
			}
			if f.Kind == "ready" && !admitted {
				admitted = true
				close(ready)
				continue
			}
			if !admitted {
				c.fail(errors.New("Perfetto helper failed before readiness"))
				break
			}
			if err := c.record(f); err != nil {
				c.fail(err)
				break
			}
		}
		if err := scan.Err(); err != nil {
			c.fail(errors.New("Perfetto frame exceeds read budget"))
		}
		c.mu.Lock()
		bad := c.err != nil
		c.mu.Unlock()
		if bad {
			killLogProcess(c.cmd)
		}
		waitErr := c.cmd.Wait()
		c.mu.Lock()
		defer c.mu.Unlock()
		if waitErr != nil || !c.final {
			c.err = errors.Join(c.err, errors.New("Perfetto helper exited without verified final coverage"))
		}
		if c.err != nil {
			c.coverage.Modules["android-perfetto"] = "failed"
			c.coverage.Missing["capture_failed"]++
		}
		c.coverage.Stopped = time.Now().UTC()
	}()
	if err = json.NewEncoder(c.input).Encode(map[string]any{"binding": c.Binding, "package": c.Package, "seconds": c.Seconds}); err != nil {
		c.fail(err)
		c.Stop()
		return err
	}
	select {
	case <-ready:
		return nil
	case <-c.done:
		return c.Err()
	case <-ctx.Done():
		c.Stop()
		return ctx.Err()
	case <-time.After(45 * time.Second):
		c.Stop()
		return errors.New("Perfetto readiness timed out")
	}
}
func (c *AndroidPerfetto) fail(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.err = errors.Join(c.err, err)
}
func (c *AndroidPerfetto) record(f perfettoFrame) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.final {
		return errors.New("Perfetto data after completion")
	}
	data := map[string]any{}
	var raw []byte
	kind := ""
	switch f.Kind {
	case "chunk":
		digest, err := hex.DecodeString(f.Digest)
		if err != nil || len(digest) != 32 || f.Total < 1 || f.Total > 6 || f.Index != c.chunks || f.Index >= f.Total || c.reported || (c.total != 0 && (f.Total != c.total || f.Digest != c.digest)) {
			return errors.New("invalid Perfetto chunk manifest")
		}
		raw, err = base64.StdEncoding.DecodeString(f.Data)
		if err != nil || len(raw) == 0 || len(raw) > 2<<20 || c.bytes+len(raw) > 12<<20 {
			return errors.New("Perfetto trace storage budget exceeded")
		}
		c.checksum.Write(raw)
		c.chunks++
		c.bytes += len(raw)
		c.total = f.Total
		c.digest = f.Digest
		data = map[string]any{"index": f.Index, "chunks": f.Total, "trace_sha256": f.Digest, "scope": "owned device-wide trace; unredacted protected binary", "mime_type": "application/octet-stream"}
		kind = "android.perfetto.chunk"
	case "report":
		var r perfettoReport
		if len(f.Report) > 2<<20 || json.Unmarshal(f.Report, &r) != nil || c.reported || r.Package != c.Package || r.Boot != c.Binding["boot_id"] || r.Serial != c.Binding["serial"] || r.Digest != c.digest || r.Bytes != c.bytes || c.chunks != c.total || c.chunks == 0 || hex.EncodeToString(c.checksum.Sum(nil)) != c.digest || r.Total < 0 || r.Omitted != r.Total-len(r.Slices) || r.Omitted < 0 || len(r.Slices) > 2000 || len(r.Processes) > 64 || len(r.Diagnostics) > 256 || (r.EndedBy != "duration_limit" && r.EndedBy != "stop_requested") {
			return errors.New("invalid Perfetto report binding or trace checksum")
		}
		epochs := map[int]int{}
		pids := []int{}
		for _, p := range r.Processes {
			if p.PID <= 0 || p.UPID <= 0 || p.Cmdline != c.Package || epochs[p.UPID] != 0 {
				return errors.New("invalid Perfetto process scope")
			}
			epochs[p.UPID] = p.PID
			pids = append(pids, p.PID)
		}
		for _, s := range r.Slices {
			ts, e1 := strconv.ParseInt(s.TS, 10, 64)
			dur, e2 := strconv.ParseInt(s.Dur, 10, 64)
			if epochs[s.UPID] != s.PID || s.PID <= 0 || s.TID <= 0 || e1 != nil || e2 != nil || ts < 0 || dur < -1 || len(s.Name) > 4096 {
				return errors.New("invalid Perfetto slice scope")
			}
			if dur == -1 {
				c.coverage.Missing["unfinished_app_slices"]++
			}
		}
		c.coverage.Missing["app_slice_budget"] = uint64(r.Omitted)
		if len(r.Processes) == 0 {
			c.coverage.Missing["app_not_observed"]++
		}
		loss := uint64(0)
		for _, d := range r.Diagnostics {
			if len(d.Name) > 4096 || ^uint64(0)-loss < d.Value {
				return errors.New("invalid Perfetto diagnostic")
			}
			loss += d.Value
		}
		c.coverage.Missing["reported_trace_diagnostics"] = loss
		raw = f.Report
		kind = "android.perfetto.report"
		data = map[string]any{"package": r.Package, "device_pids": pids, "pid_namespace": "Android device", "process_epochs": len(r.Processes), "recorded_app_slices": len(r.Slices), "total_app_slices": r.Total, "omitted_app_slices": r.Omitted, "trace_sha256": r.Digest, "trace_bytes": r.Bytes, "chunks": c.total, "ended_by": r.EndedBy, "diagnostic_count": len(r.Diagnostics), "redaction": "slice names and source trace rows require explicit artifact access"}
		c.reported = true
	case "complete":
		if !c.reported {
			return errors.New("Perfetto completion without protected report")
		}
		c.final = true
		c.coverage.Modules["android-perfetto"] = "recorded bounded window"
		return nil
	default:
		return errors.New("Perfetto helper failure or unknown frame")
	}
	sum := sha256.Sum256(raw)
	data["sha256"] = hex.EncodeToString(sum[:])
	data["bytes"] = len(raw)
	_, err := c.Store.Append(evidence.Event{RunID: c.Scope.RunID, AccountID: c.Scope.AccountID, EnvironmentID: c.Scope.EnvironmentID, ProcessID: c.Scope.ProcessID, SessionID: stringBinding(c.Binding, "boot_id"), TargetID: stringBinding(c.Binding, "serial"), TargetType: "android-emulator", Kind: kind, Clock: evidence.Clock{Source: "host-receipt", Normalized: time.Now().UTC(), UncertaintyMS: -1, Basis: "batch ingestion; source trace clocks remain protected; no action-time mapping"}, Data: data}, raw)
	if err == nil {
		c.coverage.Events++
	} else {
		c.coverage.Missing["evidence_write_failed"]++
	}
	return err
}
func (c *AndroidPerfetto) Stop() (evidence.Coverage, error) {
	c.once.Do(func() {
		if c.input != nil {
			c.input.Close()
		}
		if c.done != nil {
			select {
			case <-c.done:
			case <-time.After(45 * time.Second):
				killLogProcess(c.cmd)
				<-c.done
				c.fail(errors.New("Perfetto helper forced stop"))
			}
		}
	})
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.coverage, c.err
}
func (c *AndroidPerfetto) Done() <-chan struct{} { return c.done }
func (c *AndroidPerfetto) Err() error            { c.mu.Lock(); defer c.mu.Unlock(); return c.err }

func stringBinding(binding map[string]any, key string) string {
	value, _ := binding[key].(string)
	return value
}
