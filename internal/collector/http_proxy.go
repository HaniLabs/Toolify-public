package collector

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

// HTTPProxyConfig selects decoded cleartext HTTP observation through an owned
// local proxy. Origin selection is not an application/process identity proof.
type HTTPProxyConfig struct {
	Origins           []string `json:"origins"`
	ListenPort        int      `json:"listen_port"`
	EmulatorHostAlias bool     `json:"emulator_host_alias"`
}

func (v HTTPProxyConfig) Validate() error {
	if len(v.Origins) < 1 || len(v.Origins) > 16 || v.ListenPort < 0 || v.ListenPort > 65535 {
		return errors.New("invalid HTTP capture bounds")
	}
	seen := map[string]bool{}
	for _, origin := range v.Origins {
		u, e := url.Parse(origin)
		if e != nil || u.Scheme != "http" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
			return errors.New("HTTP capture requires canonical literal IPv4 origins")
		}
		a, e := netip.ParseAddrPort(u.Host)
		if e != nil || !a.Addr().Is4() || a.Port() == 0 || a.Addr().IsUnspecified() || a.Addr().IsMulticast() || a.Addr().String() == "255.255.255.255" || origin != "http://"+a.String() || seen[origin] {
			return errors.New("invalid or duplicate HTTP capture origin")
		}
		seen[origin] = true
	}
	return nil
}

type HTTPProxy struct {
	Scope          Scope
	Store          *evidence.Store
	Python, Helper string
	Config         HTTPProxyConfig
	// Called before sending configuration; the child cannot listen or forward
	// until ownership has been persisted by an integrating coordinator.
	OnOwnership func(pid int) error
	Listen      string
	mu          sync.Mutex
	action      string
	coverage    evidence.Coverage
	cmd         *exec.Cmd
	input       io.WriteCloser
	done        chan struct{}
	once        sync.Once
	err         error
	final       bool
	bytes       int
}

var _ Collector = (*HTTPProxy)(nil)

type httpProxyFrame struct {
	Kind     string            `json:"kind"`
	Version  string            `json:"version"`
	Listen   []json.RawMessage `json:"listen"`
	FlowID   string            `json:"flow_id"`
	Origin   string            `json:"origin"`
	Method   string            `json:"method"`
	Status   int               `json:"status"`
	Failed   bool              `json:"failed"`
	Started  float64           `json:"started"`
	Finished float64           `json:"finished"`
	Missing  map[string]uint64 `json:"missing"`
}

func (c *HTTPProxy) Start(ctx context.Context) error {
	c.coverage = evidence.Coverage{Collector: "mitmproxy-http", Started: time.Now().UTC(), Modules: map[string]string{"http-proxy": "enabled"}, Missing: map[string]uint64{}, Limitations: []string{
		"selected cleartext HTTP origins only; no HTTPS CONNECT, upgrades or other protocols",
		"proxy connection/flow identity is observed; app, device and helper-process attribution are unknown",
		"Cua action links use host receipt timing only; no action causality",
		"host wall source timestamps retained; receipt normalized; clock jumps and buffering uncertainty unmeasured",
		"64 KiB body and 32 KiB header originals per message; 8 MiB/5000 events per capture; bounded queues",
		"16 connections and concurrent flows; 1 MiB body limit can reject traffic; collection is not transparent",
		"emulator alias is an explicit destination remap, not transparent original-server attribution",
		"private original URLs, headers and bodies require encrypted artifact access; metadata excludes their contents",
		"local clients can reach the listener; no authenticated app/device identity or traffic containment",
	}}
	if e := c.Config.Validate(); e != nil {
		return e
	}
	if c.Store == nil {
		return errors.New("HTTP capture evidence store required")
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	c.cmd = exec.Command(c.Python, "-u", c.Helper)
	configureLogProcess(c.cmd)
	in, e := c.cmd.StdinPipe()
	if e != nil {
		return e
	}
	c.input = in
	out, e := c.cmd.StdoutPipe()
	if e != nil {
		return e
	}
	if e = c.cmd.Start(); e != nil {
		return e
	}
	c.done = make(chan struct{})
	ready := make(chan struct{})
	var readyOnce sync.Once
	go func() {
		defer close(c.done)
		scan := bufio.NewScanner(out)
		scan.Buffer(make([]byte, 4096), 400001)
		for scan.Scan() {
			raw := append([]byte(nil), scan.Bytes()...)
			var row httpProxyFrame
			if json.Unmarshal(raw, &row) != nil {
				c.missing("invalid_helper_frame", 1)
				continue
			}
			switch row.Kind {
			case "ready":
				var host string
				var port int
				if len(row.Listen) != 2 || json.Unmarshal(row.Listen[0], &host) != nil || json.Unmarshal(row.Listen[1], &port) != nil || host != "127.0.0.1" || port < 1 || port > 65535 || row.Version != "12.3.0" || c.Config.ListenPort != 0 && c.Config.ListenPort != port {
					c.missing("invalid_listener", 1)
					continue
				}
				c.mu.Lock()
				c.Listen = net.JoinHostPort(host, strconv.Itoa(port))
				c.mu.Unlock()
				readyOnce.Do(func() { close(ready) })
			case "coverage":
				c.mu.Lock()
				c.final = true
				for k, n := range row.Missing {
					c.coverage.Missing[k] += n
					switch k {
					case "helper_queue_full", "event_budget", "byte_budget", "frame_budget":
						c.coverage.Dropped += int(n)
					}
				}
				c.mu.Unlock()
			case "flow":
				c.recordHTTP(row, raw)
			default:
				c.missing("unknown_helper_frame", 1)
			}
		}
		scanErr := scan.Err()
		waitErr := c.cmd.Wait()
		c.mu.Lock()
		defer c.mu.Unlock()
		if scanErr != nil {
			c.coverage.Missing["pipe_read_failed"]++
			c.err = errors.Join(c.err, errors.New("HTTP capture protocol read failed"))
		}
		if waitErr != nil {
			c.err = errors.Join(c.err, errors.New("HTTP capture helper exited unsuccessfully"))
		}
		if !c.final {
			c.coverage.Missing["missing_final_coverage"]++
			c.err = errors.Join(c.err, errors.New("HTTP capture final coverage missing"))
		}
	}()
	if c.OnOwnership != nil {
		if e = c.OnOwnership(c.cmd.Process.Pid); e != nil {
			_, cleanupErr := c.Stop()
			return errors.Join(e, cleanupErr)
		}
	}
	if e = json.NewEncoder(in).Encode(c.Config); e != nil {
		_, cleanupErr := c.Stop()
		return errors.Join(errors.New("HTTP capture configuration delivery failed"), cleanupErr)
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
		return errors.New("HTTP capture startup timeout")
	case <-c.done:
		return errors.Join(errors.New("HTTP capture startup failed"), c.Err())
	}
}
func (c *HTTPProxy) missing(reason string, n uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.coverage.Missing[reason] += n
	c.coverage.Dropped += int(n)
}
func (c *HTTPProxy) recordHTTP(row httpProxyFrame, raw []byte) {
	allowed := false
	for _, origin := range c.Config.Origins {
		if row.Origin == origin {
			allowed = true
		}
	}
	if !allowed || len(row.FlowID) != 36 || row.Started <= 0 || row.Finished <= 0 || len(row.Method) < 1 || len(row.Method) > 16 || strings.Trim(row.Method, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") != "" || row.Status < 0 || row.Status > 599 {
		c.missing("invalid_flow_scope", 1)
		return
	}
	c.mu.Lock()
	over := c.coverage.Events >= 5000 || c.bytes+len(raw) > 8<<20
	action := c.action
	if !over {
		c.bytes += len(raw)
	}
	c.mu.Unlock()
	if over {
		c.missing("host_capture_budget", 1)
		return
	}
	now := time.Now().UTC()
	var links []evidence.Link
	if action != "" {
		links = []evidence.Link{{ActionID: action, Status: "inferred", Basis: "proxy response received during Cua action window; buffering and shared listener exclude causal attribution"}}
	}
	data := map[string]any{"origin": row.Origin, "method": row.Method, "status": row.Status, "failed": row.Failed, "bytes": len(raw), "sha256": digest(raw), "source_started": row.Started, "source_finished": row.Finished, "collector_version": "12.3.0", "attribution": "proxy flow only; app/process/device unknown", "content_policy": "URL, headers and body originals encrypted; no free-text content in metadata", "emulator_host_alias": c.Config.EmulatorHostAlias}
	_, e := c.Store.Append(evidence.Event{RunID: c.Scope.RunID, AccountID: c.Scope.AccountID, EnvironmentID: c.Scope.EnvironmentID, Kind: "network.http.flow", RequestID: row.FlowID, TargetType: "http-proxy", TargetID: c.Listen, Clock: evidence.Clock{Source: "mitmproxy-host-wall", Value: row.Started, Unit: "unix-seconds", Normalized: now, Basis: "host receipt; original flow timestamps retained", UncertaintyMS: -1}, Links: links, Data: data}, raw)
	c.mu.Lock()
	defer c.mu.Unlock()
	if e != nil {
		c.coverage.Dropped++
		c.coverage.Missing["evidence_append_failed"]++
		c.err = errors.New("HTTP capture evidence append failed")
	} else {
		c.coverage.Events++
	}
}
func (c *HTTPProxy) Stop() (evidence.Coverage, error) {
	c.once.Do(func() {
		if c.input != nil {
			c.input.Close()
		}
		if c.done != nil {
			select {
			case <-c.done:
			case <-time.After(15 * time.Second):
				killLogProcess(c.cmd)
				<-c.done
				c.mu.Lock()
				c.err = errors.Join(c.err, errors.New("HTTP capture forced stop"))
				c.coverage.Missing["forced_stop"]++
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
func (c *HTTPProxy) Done() <-chan struct{} { return c.done }
func (c *HTTPProxy) Err() error            { c.mu.Lock(); defer c.mu.Unlock(); return c.err }
func (c *HTTPProxy) BeginAction(id string) { c.mu.Lock(); defer c.mu.Unlock(); c.action = id }
func (c *HTTPProxy) EndAction(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.action == id {
		c.action = ""
	}
}
