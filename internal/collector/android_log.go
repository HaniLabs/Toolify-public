package collector

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"sync"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

// AndroidLog is an opt-in external collector. Cua still owns interaction and
// the emulator. This helper may only observe its supplied boot/package binding.
type AndroidLog struct {
	action                  string
	Scope                   Scope
	Store                   *evidence.Store
	Python, Helper, Package string
	Helpers                 []string
	Binding                 map[string]any
	mu                      sync.Mutex
	coverage                evidence.Coverage
	cmd                     *exec.Cmd
	input                   io.WriteCloser
	done                    chan struct{}
	once                    sync.Once
	err                     error
	bytes                   int
	final                   bool
}
type androidLogFrame struct {
	Action       string            `json:"-"`
	Received     time.Time         `json:"-"`
	Kind         string            `json:"kind"`
	Epoch        float64           `json:"epoch"`
	ProcessName  string            `json:"process_name"`
	UID          int               `json:"uid"`
	PID          int               `json:"pid"`
	TID          int               `json:"tid"`
	Priority     string            `json:"priority"`
	Raw          string            `json:"raw"`
	StartTicks   string            `json:"start_ticks"`
	HostSent     float64           `json:"host_sent"`
	HostReceived float64           `json:"host_received"`
	Missing      map[string]uint64 `json:"missing"`
	Failed       bool              `json:"failed"`
}

var _ Collector = (*AndroidLog)(nil)

func (c *AndroidLog) Start(ctx context.Context) (err error) {
	c.coverage = evidence.Coverage{Collector: "android-logcat-stream", Started: time.Now().UTC(), Modules: map[string]string{"android-logcat": "enabled"}, Missing: map[string]uint64{}, Limitations: []string{"main process only unless private helper suffixes selected; shared services excluded", "attachment polling every second; startup and restart gaps; process identity last sampled, not per-line proof", "device log-buffer loss is unknown; only helper/host omissions counted", "device epoch retained with host sample interval; normalized time is host receipt, clock drift/jumps unmeasured", "timing proximity is not causality; raw messages remain encrypted", "logcat text uses UTF-8 replacement for undecodable bytes; not a binary log-buffer archive"}}
	if len(c.Helpers) > 0 {
		c.coverage.Limitations = append(c.coverage.Limitations, "selected exact private names and unique package UID sampled; no parentage or IPC causality; isolated UID processes excluded; all streams share queues and capture budgets")
	}
	defer func() {
		if err != nil {
			c.mu.Lock()
			c.err = errors.Join(c.err, err)
			c.coverage.Missing["startup_failed"]++
			c.coverage.Modules["android-logcat"] = "failed"
			c.mu.Unlock()
		}
	}()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	c.cmd = exec.Command(c.Python, "-u", c.Helper)
	configureLogProcess(c.cmd)
	in, err := c.cmd.StdinPipe()
	if err != nil {
		return err
	}
	c.input = in
	out, err := c.cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err = c.cmd.Start(); err != nil {
		return err
	}
	c.done = make(chan struct{})
	ready := make(chan struct{})
	queue := make(chan androidLogFrame, 256)
	written := make(chan struct{})
	go func() {
		defer close(written)
		for row := range queue {
			c.record(row)
		}
	}()
	go func() {
		defer close(c.done)
		scan := bufio.NewScanner(out)
		scan.Buffer(make([]byte, 4096), 131072)
		signaled := false
		for scan.Scan() {
			var row androidLogFrame
			if json.Unmarshal(scan.Bytes(), &row) != nil {
				c.missing("invalid_helper_frame", 1)
				continue
			}
			if row.Kind == "ready" {
				if !signaled {
					close(ready)
					signaled = true
				}
				continue
			}
			if row.Kind == "coverage" {
				c.mu.Lock()
				c.final = true
				for k, n := range row.Missing {
					c.coverage.Missing[k] += n
					if k == "helper_queue_full" || k == "oversized_log_line" {
						c.coverage.Dropped += int(n)
					}
				}
				if row.Failed {
					c.err = errors.New("Android log observation failed")
				}
				c.mu.Unlock()
				continue
			}
			row.Received = time.Now().UTC()
			c.mu.Lock()
			row.Action = c.action
			c.mu.Unlock()
			if row.Kind != "log" {
				queue <- row
				continue
			}
			select {
			case queue <- row:
			default:
				c.missing("host_queue_full", 1)
			}
		}
		close(queue)
		<-written
		readErr := scan.Err()
		waitErr := c.cmd.Wait()
		c.mu.Lock()
		c.err = errors.Join(c.err, readErr, waitErr)
		if !c.final {
			c.coverage.Missing["missing_final_coverage"]++
			c.err = errors.Join(c.err, errors.New("Android log collector ended without coverage"))
		}
		c.mu.Unlock()
	}()
	data, _ := json.Marshal(map[string]any{"binding": c.Binding, "package": c.Package, "helpers": c.Helpers})
	if _, err = in.Write(append(data, '\n')); err != nil {
		c.Stop()
		return err
	}
	timer := time.NewTimer(25 * time.Second)
	defer timer.Stop()
	select {
	case <-ready:
		return nil
	case <-ctx.Done():
		c.Stop()
		return ctx.Err()
	case <-timer.C:
		c.Stop()
		return errors.New("Android log collector readiness timeout")
	case <-c.done:
		c.mu.Lock()
		defer c.mu.Unlock()
		return errors.Join(errors.New("Android log collector did not start"), c.err)
	}
}
func (c *AndroidLog) missing(reason string, count uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.coverage.Missing[reason] += count
	c.coverage.Dropped += int(count)
}
func (c *AndroidLog) record(row androidLogFrame) {
	if row.Kind != "log" && row.Kind != "process.bound" && row.Kind != "process.unbound" && row.Kind != "process.unavailable" {
		c.missing("unknown_helper_event", 1)
		return
	}
	if row.Kind != "process.unavailable" && (row.PID < 1 || row.StartTicks == "") {
		c.missing("missing_process_scope", 1)
		return
	}
	// Legacy main-only helpers emitted no name or UID. Explicit helper mode
	// requires both fields and never upgrades old frames to observed identities.
	name := row.ProcessName
	if name == "" && len(c.Helpers) == 0 {
		name = c.Package
	}
	allowed := name == c.Package
	for _, suffix := range c.Helpers {
		if name == c.Package+":"+suffix {
			allowed = true
		}
	}
	if !allowed || (len(c.Helpers) > 0 && (row.ProcessName == "" || row.UID < 10000 || row.UID >= 100000)) {
		c.missing("invalid_selected_process", 1)
		return
	}
	raw := []byte(nil)
	data := map[string]any{"package": c.Package, "process_start_ticks": row.StartTicks, "emulator_process_id": c.Scope.ProcessID, "pid_namespace": "Android device", "attribution": "sampled PID/start identity; no action causality"}
	data["process_name"] = name
	if row.UID > 0 {
		data["uid"] = row.UID
	}
	if name == c.Package {
		data["process_role"] = "main"
	} else {
		data["process_role"] = "selected-private-helper"
	}
	if len(c.Helpers) > 0 {
		data["attribution"] = "sampled exact cmdline, unique package UID and PID/start identity; no parentage or action causality"
	}
	if row.Kind == "log" {
		if row.TID < 1 || row.Epoch <= 0 || len(row.Raw) > 16384 || len(row.Priority) != 1 {
			c.missing("invalid_log_record", 1)
			return
		}
		c.mu.Lock()
		over := c.coverage.Events >= 5000 || c.bytes+len(row.Raw) > 8<<20
		if !over {
			c.bytes += len(row.Raw)
		}
		c.mu.Unlock()
		if over {
			c.missing("capture_log_budget", 1)
			return
		}
		raw = []byte(row.Raw)
		hash := sha256.Sum256(raw)
		data["sha256"] = hex.EncodeToString(hash[:])
		data["bytes"] = len(raw)
		data["priority"] = row.Priority
		data["redaction"] = "log text is encrypted; explicit artifact grant required"
	} else if row.Kind == "process.bound" {
		data["host_sample_sent"] = row.HostSent
		data["host_sample_received"] = row.HostReceived
		data["device_epoch_sample"] = row.Epoch
	}
	serial, _ := c.Binding["serial"].(string)
	boot, _ := c.Binding["boot_id"].(string)
	clock := evidence.Clock{Source: "android-epoch", Value: row.Epoch, Unit: "seconds", Normalized: row.Received, Basis: "host receipt; device epoch and sample interval retained without synchronization claim", UncertaintyMS: -1}
	if row.Epoch <= 0 {
		clock.Source = "host-wall"
		clock.Value = float64(row.Received.UnixNano()) / 1e9
		clock.Basis = "host receipt; device source timestamp unavailable"
	}
	var links []evidence.Link
	if row.Kind == "log" && row.Action != "" {
		links = []evidence.Link{{ActionID: row.Action, Status: "inferred", Basis: "host receipt during Cua call; device buffering and timestamp uncertainty exclude causal proof"}}
	}
	_, err := c.Store.Append(evidence.Event{RunID: c.Scope.RunID, AccountID: c.Scope.AccountID, EnvironmentID: c.Scope.EnvironmentID, Kind: "android.stream." + row.Kind, TargetID: serial, TargetType: "android-process", SessionID: boot, ProcessID: row.PID, ThreadID: row.TID, Clock: clock, Links: links, Data: data}, raw)
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		c.coverage.Dropped++
		c.coverage.Missing["evidence_append_failed"]++
		if c.err == nil {
			c.err = errors.New("Android log evidence append failed")
		}
	} else {
		c.coverage.Events++
	}
}
func (c *AndroidLog) Stop() (evidence.Coverage, error) {
	c.once.Do(func() {
		if c.input != nil {
			c.input.Close()
		}
		if c.done != nil {
			select {
			case <-c.done:
			case <-time.After(20 * time.Second):
				killLogProcess(c.cmd)
				<-c.done
				c.mu.Lock()
				c.err = errors.Join(c.err, errors.New("Android log helper forced stop"))
				c.mu.Unlock()
			}
		}
		c.mu.Lock()
		c.coverage.Stopped = time.Now().UTC()
		c.mu.Unlock()
	})
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.coverage, c.err
}

func (c *AndroidLog) Done() <-chan struct{} { return c.done }
func (c *AndroidLog) Err() error            { c.mu.Lock(); defer c.mu.Unlock(); return c.err }

func (c *AndroidLog) BeginAction(action string) { c.mu.Lock(); defer c.mu.Unlock(); c.action = action }
func (c *AndroidLog) EndAction(action string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.action == action {
		c.action = ""
	}
}
