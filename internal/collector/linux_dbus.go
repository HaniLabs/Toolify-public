package collector

import (
	"bufio"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"sync"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/spaces"
)

//go:embed linux_dbus.py
var linuxDBusProgram string

// LinuxDBus observes existing session-bus connections of one bound process.
// Only the embedded program is sent to Cua; no guest command is user supplied.
type LinuxDBus struct {
	Scope       Scope
	Store       *evidence.Store
	Config      spaces.Config
	Target      spaces.Target
	Binding     spaces.Binding
	OnOwnership func(*spaces.Ownership) error
	mu          sync.Mutex
	action      string
	coverage    evidence.Coverage
	cmd         *exec.Cmd
	input       io.WriteCloser
	output      io.ReadCloser
	owned       *spaces.Ownership
	done        chan struct{}
	once        sync.Once
	err         error
	final       bool
	bytes       int
	bus         string
	names       map[string]bool
	calls       map[string]string
}
type dbusFrame struct {
	HelperPID      int               `json:"helper_pid"`
	MonitorPID     int               `json:"monitor_pid"`
	MonitorVersion string            `json:"monitor_version"`
	Kind           string            `json:"kind"`
	Bus            string            `json:"bus_id"`
	Names          []string          `json:"names"`
	PID            int               `json:"pid"`
	Start          string            `json:"start_ticks"`
	Epoch          float64           `json:"epoch"`
	Type           string            `json:"type"`
	Sender         string            `json:"sender"`
	Destination    string            `json:"destination"`
	Serial         uint64            `json:"serial"`
	ReplySerial    uint64            `json:"reply_serial"`
	Raw            string            `json:"raw"`
	Missing        map[string]uint64 `json:"missing"`
	Failed         bool              `json:"failed"`
	Received       time.Time         `json:"-"`
	Action         string            `json:"-"`
}

var dbusUnique = regexp.MustCompile(`^:[0-9]+\.[0-9]+$`)
var dbusID = regexp.MustCompile(`^[a-f0-9]{32}$`)
var _ Collector = (*LinuxDBus)(nil)

func (c *LinuxDBus) Start(ctx context.Context) (err error) {
	c.coverage = evidence.Coverage{Collector: "linux-dbus-stream", Started: time.Now().UTC(), Modules: map[string]string{"linux-dbus": "enabled"}, Missing: map[string]uint64{}, Limitations: []string{
		"initial unique session-bus connections of exact bound PID only; later connections, helpers and system bus excluded",
		"sender/destination unique-name filters may omit incoming calls addressed only to well-known aliases",
		"process birth checked at attach and every second; no per-message process proof or function-stack attribution",
		"busctl JSON preserves decoded message values, not original wire bytes; bus/library loss is unknown",
		"guest monitor receive epoch retained; host receipt is normalized time with unknown clock offset and buffering",
		"call/reply serial association is protocol evidence; host receipt during Cua call is inferred timing, not UI causality",
		"4096 messages, 8 MiB, 64 KiB per message and 30 minutes; bounded queues report observed omissions",
		"raw message headers and payloads encrypted; explicit artifact grant required",
	}}
	c.calls = map[string]string{}
	defer func() {
		if err != nil {
			c.mu.Lock()
			c.err = errors.Join(c.err, err)
			c.coverage.Missing["startup_failed"]++
			c.coverage.Modules["linux-dbus"] = "failed"
			c.mu.Unlock()
		}
	}()
	if err = ctx.Err(); err != nil {
		return err
	}
	if c.Store == nil || c.OnOwnership == nil || c.Scope.ProcessID != c.Binding.ProcessID {
		return errors.New("D-Bus requires store, durable ownership callback and matching process binding")
	}
	c.cmd, err = spaces.ObserverCommand(c.Config, c.Target, linuxDBusProgram)
	if err != nil {
		return err
	}
	c.input, err = c.cmd.StdinPipe()
	if err != nil {
		return err
	}
	c.output, err = c.cmd.StdoutPipe()
	if err != nil {
		c.input.Close()
		return err
	}
	if err = c.cmd.Start(); err != nil {
		c.input.Close()
		c.output.Close()
		return err
	}
	c.done = make(chan struct{})
	ready := make(chan struct{})
	go c.read(ready)
	c.owned, err = spaces.ObserverIdentity(c.cmd, c.Config, c.Target)
	if err == nil {
		err = c.OnOwnership(c.owned)
	}
	if err != nil {
		_, closeErr := c.Stop()
		return errors.Join(err, closeErr)
	}
	binding, _ := json.Marshal(map[string]any{"process_id": c.Binding.ProcessID, "boot_id": c.Binding.BootID, "process_start": c.Binding.ProcessStart})
	if _, err = c.input.Write(append(binding, '\n')); err != nil {
		_, closeErr := c.Stop()
		return errors.Join(err, closeErr)
	}
	timer := time.NewTimer(25 * time.Second)
	defer timer.Stop()
	select {
	case <-ready:
		return nil
	case <-ctx.Done():
		err = ctx.Err()
	case <-timer.C:
		err = errors.New("D-Bus observer readiness timeout")
	case <-c.done:
		err = errors.New("D-Bus observer ended before readiness")
	}
	_, closeErr := c.Stop()
	return errors.Join(err, closeErr)
}
func (c *LinuxDBus) read(ready chan struct{}) {
	defer close(c.done)
	queue := make(chan dbusFrame, 256)
	written := make(chan struct{})
	go func() {
		defer close(written)
		for row := range queue {
			c.record(row)
		}
	}()
	scan := bufio.NewScanner(c.output)
	scan.Buffer(make([]byte, 4096), 512<<10)
	signaled := false
	for scan.Scan() {
		var row dbusFrame
		if json.Unmarshal(scan.Bytes(), &row) != nil {
			c.missing("invalid_helper_frame", 1)
			continue
		}
		if row.Kind == "ready" {
			valid := !signaled && dbusID.MatchString(row.Bus) && row.PID == c.Binding.ProcessID && row.Start == c.Binding.ProcessStart && len(row.Names) > 0 && len(row.Names) <= 16
			names := map[string]bool{}
			for _, n := range row.Names {
				valid = valid && dbusUnique.MatchString(n) && !names[n]
				names[n] = true
			}
			if !valid {
				c.fail("invalid D-Bus readiness")
				continue
			}
			// Readiness publication synchronizes immutable binding with the writer.
			c.bus = row.Bus
			c.names = names
			helperHash := sha256.Sum256([]byte(linuxDBusProgram))
			_, appendErr := c.Store.Append(evidence.Event{RunID: c.Scope.RunID, AccountID: c.Scope.AccountID, EnvironmentID: c.Scope.EnvironmentID, Kind: "linux.dbus.bound", ProcessID: c.Binding.ProcessID, TargetID: c.Binding.Space, TargetType: "linux-session-bus", SessionID: c.Binding.BootID, Data: map[string]any{"bus_id": row.Bus, "unique_names": row.Names, "process_start_ticks": row.Start, "helper_pid": row.HelperPID, "monitor_pid": row.MonitorPID, "monitor_version": row.MonitorVersion, "helper_sha256": hex.EncodeToString(helperHash[:]), "readiness": "observed reply to independent metadata connection GetId probe", "pid_namespace": "Linux Space guest"}}, nil)
			if appendErr != nil {
				c.fail("D-Bus binding evidence append failed")
				c.input.Close()
				continue
			}
			c.mu.Lock()
			c.coverage.Events++
			c.mu.Unlock()
			signaled = true
			close(ready)
			continue
		}
		if row.Kind == "coverage" {
			c.mu.Lock()
			if c.final {
				c.err = errors.Join(c.err, errors.New("duplicate D-Bus coverage"))
			}
			c.final = true
			for k, n := range row.Missing {
				c.coverage.Missing[k] += n
				if k == "guest_queue_full" || k == "oversized_message" || k == "message_decode_failed" || k == "stop_queue_omitted" {
					c.coverage.Dropped += int(n)
				}
			}
			if row.Failed {
				c.err = errors.Join(c.err, errors.New("D-Bus guest observation failed"))
			}
			c.mu.Unlock()
			continue
		}
		if !signaled || row.Kind != "message" {
			c.missing("unexpected_helper_frame", 1)
			continue
		}
		c.mu.Lock()
		afterFinal := c.final
		row.Action = c.action
		c.mu.Unlock()
		if afterFinal {
			c.fail("D-Bus message after final coverage")
			continue
		}
		row.Received = time.Now().UTC()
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
	defer c.mu.Unlock()
	c.err = errors.Join(c.err, readErr, waitErr)
	if !c.final {
		c.coverage.Missing["missing_final_coverage"]++
		c.err = errors.Join(c.err, &spaces.CleanupError{Err: errors.New("D-Bus observer ended without final coverage; guest drain unverified")})
	}
}
func (c *LinuxDBus) fail(message string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.err = errors.Join(c.err, errors.New(message))
}
func (c *LinuxDBus) missing(reason string, n uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.coverage.Missing[reason] += n
	c.coverage.Dropped += int(n)
}
func (c *LinuxDBus) record(row dbusFrame) {
	if row.PID != c.Binding.ProcessID || row.Start != c.Binding.ProcessStart || row.Bus != c.bus || (!c.names[row.Sender] && !c.names[row.Destination]) || row.Epoch <= 0 || row.Serial == 0 || row.Serial > 0xffffffff || row.ReplySerial > 0xffffffff || len(row.Raw) == 0 || len(row.Raw) > 65536 || !json.Valid([]byte(row.Raw)) {
		c.missing("invalid_message_scope", 1)
		return
	}
	if row.Type != "method_call" && row.Type != "method_return" && row.Type != "error" && row.Type != "signal" {
		c.missing("unknown_message_type", 1)
		return
	}
	// Protocol serials are namespaced by this bus and caller unique connection.
	request := ""
	if row.Type == "method_call" && dbusUnique.MatchString(row.Sender) {
		request = fmt.Sprintf("%s/%s/%d", row.Bus, row.Sender, row.Serial)
	}
	if (row.Type == "method_return" || row.Type == "error") && row.ReplySerial > 0 && dbusUnique.MatchString(row.Destination) {
		request = fmt.Sprintf("%s/%s/%d", row.Bus, row.Destination, row.ReplySerial)
	}
	c.mu.Lock()
	over := c.coverage.Events >= 4096 || c.bytes+len(row.Raw) > 8<<20
	if !over {
		c.bytes += len(row.Raw)
	}
	c.mu.Unlock()
	if over {
		c.missing("host_capture_budget", 1)
		return
	}
	raw := []byte(row.Raw)
	sum := sha256.Sum256(raw)
	direction := "received"
	if c.names[row.Sender] {
		direction = "sent"
	}
	if c.names[row.Sender] && c.names[row.Destination] {
		direction = "self"
	}
	data := map[string]any{"bus_id": row.Bus, "message_type": row.Type, "serial": row.Serial, "reply_serial": row.ReplySerial, "direction": direction, "process_start_ticks": row.Start, "pid_namespace": "Linux Space guest", "bytes": len(raw), "sha256": hex.EncodeToString(sum[:]), "redaction": "message headers and payload encrypted; explicit artifact grant required", "attribution": "initial bus name PID mapping plus sampled process birth; not UI causality"}
	if request != "" && row.Type != "method_call" {
		if ref := c.calls[request]; ref != "" {
			data["request_evidence_ref"] = ref
			data["association_basis"] = "same bus ID, caller unique connection and reply serial"
		} else {
			data["request_missing"] = true
		}
	}
	var links []evidence.Link
	if row.Action != "" {
		links = []evidence.Link{{ActionID: row.Action, Status: "inferred", Basis: "host receipt during Cua call; buffering and unknown clock offset exclude causal proof"}}
	}
	ev, err := c.Store.Append(evidence.Event{RunID: c.Scope.RunID, AccountID: c.Scope.AccountID, EnvironmentID: c.Scope.EnvironmentID, Kind: "linux.dbus.message", RequestID: request, ProcessID: row.PID, TargetID: c.Binding.Space, TargetType: "linux-session-bus", SessionID: c.Binding.BootID, Clock: evidence.Clock{Source: "linux-busctl-receive-epoch", Value: row.Epoch, Unit: "seconds", Normalized: row.Received, Basis: "host receipt; guest monitor receive timestamp retained without synchronization", UncertaintyMS: -1}, Links: links, Data: data}, raw)
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		c.coverage.Dropped++
		c.coverage.Missing["evidence_append_failed"]++
		c.err = errors.Join(c.err, errors.New("D-Bus evidence append failed"))
		return
	}
	c.coverage.Events++
	if row.Type == "method_call" && request != "" {
		c.calls[request] = c.Scope.RunID + "/" + ev.ID
	}
}
func (c *LinuxDBus) Stop() (evidence.Coverage, error) {
	c.once.Do(func() {
		if c.input != nil {
			c.input.Close()
		}
		if c.done != nil {
			select {
			case <-c.done:
			case <-time.After(15 * time.Second):
				c.cmd.Process.Kill()
				c.output.Close()
				<-c.done
				c.mu.Lock()
				c.err = errors.Join(c.err, &spaces.CleanupError{Err: errors.New("D-Bus client required forced stop; guest drain unverified")})
				c.mu.Unlock()
			}
			if c.owned != nil {
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				err := spaces.VerifyObserverExit(ctx, c.owned)
				cancel()
				if err != nil {
					c.mu.Lock()
					c.err = errors.Join(c.err, &spaces.CleanupError{Err: err})
					c.mu.Unlock()
				}
			}
		}
		c.mu.Lock()
		c.coverage.Stopped = time.Now().UTC()
		if c.err != nil {
			c.coverage.Modules["linux-dbus"] = "failed"
		}
		c.mu.Unlock()
	})
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.coverage, c.err
}
func (c *LinuxDBus) Done() <-chan struct{}     { return c.done }
func (c *LinuxDBus) Err() error                { c.mu.Lock(); defer c.mu.Unlock(); return c.err }
func (c *LinuxDBus) BeginAction(action string) { c.mu.Lock(); defer c.mu.Unlock(); c.action = action }
func (c *LinuxDBus) EndAction(action string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.action == action {
		c.action = ""
	}
}
