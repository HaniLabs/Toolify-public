// Package spaces binds released Cua MCP tools to an exclusively leased Linux Space.
// Cua owns desktop interaction; this adapter supplies bounds, identity and provenance.
package spaces

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gofrs/flock"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/cua"
)

type Config struct{ Binary, Home, StateDir string }
type Target struct {
	Name        string `json:"name"`
	WindowTitle string `json:"window_title"`
}
type Binding struct {
	Space         string `json:"space"`
	WindowID      string `json:"window_id"`
	WindowTitle   string `json:"window_title"`
	ProcessID     int    `json:"process_id"`
	BootID        string `json:"boot_id"`
	ProcessStart  string `json:"process_start"`
	CLIVersion    string `json:"cli_version"`
	DriverVersion string `json:"driver_version"`
}
type Node struct {
	ID     string    `json:"id"`
	Name   string    `json:"name"`
	Role   string    `json:"role"`
	Value  string    `json:"value"`
	Bounds []float64 `json:"bounds"`
}
type Snapshot struct {
	ID        string `json:"snapshot_id"`
	Nodes     []Node `json:"nodes"`
	Truncated bool   `json:"truncated"`
}
type Client struct {
	owned     *Ownership
	Binding   Binding
	cmd       *exec.Cmd
	in        io.WriteCloser
	out       *bufio.Scanner
	done      chan error
	lease     *flock.Flock
	mu        sync.Mutex
	closeOnce sync.Once
	closeErr  error
	id        int
	last      Snapshot
}

var localName = regexp.MustCompile(`^local:[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
var bootID = regexp.MustCompile(`^[a-f0-9-]{36}$`)

func (t Target) Validate() error {
	if (!localName.MatchString(t.Name) && !directLoopback(t.Name)) || strings.TrimSpace(t.WindowTitle) == "" || len(t.WindowTitle) > 256 || strings.ContainsAny(t.WindowTitle, "\x00\r\n") {
		return errors.New("Linux Space requires exact local:name or registered direct:127.0.0.1:port and window_title (1..256 bytes)")
	}
	return nil
}
func (cfg Config) command(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, cfg.Binary, args...)
	for _, e := range os.Environ() {
		if !strings.HasPrefix(e, "CUA_") {
			cmd.Env = append(cmd.Env, e)
		}
	}
	cmd.Env = append(cmd.Env, "CUA_HOME="+cfg.Home, "CUA_TELEMETRY=0")
	cmd.WaitDelay = time.Second
	return cmd
}
func Start(ctx context.Context, cfg Config, target Target) (*Client, error) {
	return StartTracked(ctx, cfg, target, nil)
}
func StartTracked(ctx context.Context, cfg Config, target Target, onOwnership func(*Ownership) error) (client *Client, err error) {
	if onOwnership != nil && !CleanupSupported() {
		return nil, errors.New("tracked Linux capture requires supported macOS or Linux host")
	}
	if err = target.Validate(); err != nil {
		return nil, err
	}
	cfg, err = canonicalConfig(cfg)
	if err != nil {
		return nil, err
	}
	lock, err := acquireLease(cfg, target)
	if err != nil {
		return nil, err
	}

	c := &Client{lease: lock, Binding: Binding{Space: target.Name, WindowTitle: target.WindowTitle, CLIVersion: "0.7.0", DriverVersion: "0.38.0"}}
	defer func() {
		if err != nil {
			if closeErr := c.Close(); closeErr != nil {
				err = errors.Join(err, &CleanupError{Err: closeErr})
			}
		}
	}()
	readiness := CheckReadiness(ctx, cfg, target)
	if !readiness.RuntimeReady {
		return nil, fmt.Errorf("Cua Linux Space unavailable: %s (runtime %s); inspect space.check", readiness.Reason, readiness.RuntimeState)
	}
	// Lifetime is owned by Close, not by the initiating request.
	c.cmd = cfg.command(context.Background(), "mcp", "--embedded", "--state-dir", cfg.StateDir, "--sandbox", target.Name, "--permissions", "sandbox:readonly,computer:all")
	configureClientProcess(c.cmd)
	c.in, err = c.cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, e := c.cmd.StdoutPipe()
	if e != nil {
		return nil, e
	}
	if err = c.cmd.Start(); err != nil {
		return nil, err
	}
	c.done = make(chan error, 1)
	go func() { c.done <- c.cmd.Wait() }()
	if CleanupSupported() {
		owned, e := clientOwnership(c.cmd, cfg, target)
		if e != nil {
			return nil, &CleanupError{Err: e}
		}
		c.owned = owned
		if onOwnership != nil {
			if e = onOwnership(owned); e != nil {
				return nil, e
			}
		}
	}
	c.out = bufio.NewScanner(stdout)
	c.out.Buffer(make([]byte, 4096), 8<<20)
	raw, err := c.rpc(ctx, "initialize", map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "workflow-program", "version": "0.1.0"}})
	if err != nil {
		return nil, err
	}
	var info struct {
		ServerInfo struct{ Name, Version string } `json:"serverInfo"`
	}
	if json.Unmarshal(raw, &info) != nil || info.ServerInfo.Name != "cua" || info.ServerInfo.Version != "0.7.0" {
		return nil, errors.New("Cua CLI MCP contract must be 0.7.0")
	}
	data, _, err := c.call(ctx, "sandbox_get", map[string]any{"name": target.Name})
	if err != nil {
		return nil, err
	}
	var sb runtimeInfo
	if json.Unmarshal(data, &sb) != nil || !sb.matches(target, false) || sb.State != "running" {
		return nil, errors.New("configured Space must match the running local VM or registered loopback connection")
	}
	wins, err := c.windows(ctx)
	if err != nil {
		return nil, err
	}
	matched := 0
	for _, w := range wins {
		if w.Title == target.WindowTitle {
			matched++
			c.Binding.WindowID = w.ID
			c.Binding.ProcessID = w.PID
		}
	}
	if matched != 1 || c.Binding.WindowID == "" || c.Binding.ProcessID <= 0 {
		return nil, errors.New("exact configured native window must identify one live process")
	}
	c.Binding.BootID, c.Binding.ProcessStart, err = c.identity(ctx)
	if err != nil {
		return nil, err
	}
	return c, nil
}

type boundedBuffer struct {
	data  []byte
	limit int
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if len(p) > b.limit-len(b.data) {
		return 0, errors.New("Cua response exceeds bound")
	}
	b.data = append(b.data, p...)
	return len(p), nil
}
func (c *Client) rpc(ctx context.Context, method string, params any) (json.RawMessage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.id++
	id := c.id
	data, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
	if err != nil {
		return nil, err
	}
	bounded, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	// Killing only this MCP client closes the sole scanner and never stops the VM.
	stop := context.AfterFunc(bounded, func() {
		if c.cmd.Process != nil {
			_ = c.cmd.Process.Kill()
		}
	})
	defer stop()
	if _, err = c.in.Write(append(data, '\n')); err != nil {
		return nil, errors.New("Cua MCP connection closed")
	}
	for c.out.Scan() {
		var r struct {
			ID     int
			Result json.RawMessage
			Error  json.RawMessage
		}
		if json.Unmarshal(c.out.Bytes(), &r) != nil {
			return nil, errors.New("invalid Cua MCP response")
		}
		if r.ID != id {
			continue
		}
		if len(r.Error) > 0 && string(r.Error) != "null" {
			return nil, errors.New("Cua MCP request refused")
		}
		if bounded.Err() != nil {
			return nil, bounded.Err()
		}
		return r.Result, nil
	}
	if bounded.Err() != nil {
		return nil, bounded.Err()
	}
	return nil, errors.New("Cua MCP response unavailable")
}
func (c *Client) call(ctx context.Context, name string, args map[string]any) ([]byte, []cua.Image, error) {
	if name != "sandbox_get" {
		args["sandbox"] = c.Binding.Space
	}
	raw, err := c.rpc(ctx, "tools/call", map[string]any{"name": name, "arguments": args})
	if err != nil {
		return nil, nil, err
	}
	var result struct {
		IsError bool                                          `json:"isError"`
		Content []struct{ Type, Text, Data, MimeType string } `json:"content"`
	}
	if json.Unmarshal(raw, &result) != nil || result.IsError {
		return nil, nil, errors.New("Cua native tool failed")
	}
	var text []byte
	var images []cua.Image
	for _, v := range result.Content {
		switch v.Type {
		case "text":
			text = append(text, []byte(v.Text)...)
		case "image":
			images = append(images, cua.Image{Data: v.Data, MimeType: v.MimeType})
		}
	}
	if len(text) > 2<<20 || len(images) > 1 {
		return nil, nil, errors.New("Cua native result exceeds bound")
	}
	var effect struct {
		Success *bool  `json:"success"`
		Effect  string `json:"effect"`
	}
	if json.Unmarshal(text, &effect) == nil && ((effect.Success != nil && !*effect.Success) || effect.Effect == "refused") {
		return nil, nil, errors.New("Cua native action refused")
	}
	return text, images, nil
}

type window struct {
	ID, Title string
	PID       int
}

func (c *Client) windows(ctx context.Context) ([]window, error) {
	raw, _, err := c.call(ctx, "computer_window_list", map[string]any{})
	if err != nil {
		return nil, err
	}
	var r struct{ Windows []window }
	if json.Unmarshal(raw, &r) != nil || len(r.Windows) > 256 {
		return nil, errors.New("invalid native window inventory")
	}
	return r.Windows, nil
}
func parseIdentity(raw []byte, pid int) (string, string, error) {
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 4 || lines[0] != "Linux" || !bootID.MatchString(lines[1]) || lines[3] != "[exit 0]" {
		return "", "", errors.New("Linux process identity unavailable")
	}
	stat := lines[2]
	end := strings.LastIndex(stat, ") ")
	if !strings.HasPrefix(stat, strconv.Itoa(pid)+" (") || end < 0 {
		return "", "", errors.New("native process identity mismatch")
	}
	fields := strings.Fields(stat[end+2:])
	if len(fields) < 20 {
		return "", "", errors.New("native process birth unavailable")
	}
	if _, err := strconv.ParseUint(fields[19], 10, 64); err != nil {
		return "", "", errors.New("invalid native process birth")
	}
	return lines[1], fields[19], nil
}
func (c *Client) identity(ctx context.Context) (string, string, error) {
	raw, _, err := c.call(ctx, "computer_shell", map[string]any{"command": fmt.Sprintf("uname -s; cat /proc/sys/kernel/random/boot_id; cat /proc/%d/stat", c.Binding.ProcessID)})
	if err != nil {
		return "", "", err
	}
	return parseIdentity(raw, c.Binding.ProcessID)
}
func (c *Client) check(ctx context.Context) error {
	boot, start, err := c.identity(ctx)
	if err != nil {
		return err
	}
	if boot != c.Binding.BootID || start != c.Binding.ProcessStart {
		return errors.New("native process or guest boot changed")
	}
	wins, err := c.windows(ctx)
	if err != nil {
		return err
	}
	for _, w := range wins {
		if w.ID == c.Binding.WindowID && w.PID == c.Binding.ProcessID && w.Title == c.Binding.WindowTitle {
			return nil
		}
	}
	return errors.New("bound native window changed or closed")
}
func (c *Client) Observe(ctx context.Context) (Snapshot, []cua.Image, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.last = Snapshot{}
	if err := c.check(ctx); err != nil {
		return Snapshot{}, nil, err
	}
	raw, _, err := c.call(ctx, "computer_get_accessibility_tree", map[string]any{"window_id": c.Binding.WindowID, "max_depth": 12})
	if err != nil {
		return Snapshot{}, nil, err
	}
	var snap Snapshot
	if json.Unmarshal(raw, &snap) != nil || snap.ID == "" || snap.Truncated || len(snap.Nodes) > 2048 {
		return Snapshot{}, nil, errors.New("native tree unavailable, truncated or over bound")
	}
	ids := map[string]bool{}
	for _, n := range snap.Nodes {
		if n.ID == "" || ids[n.ID] || len(n.Name) > 4096 || len(n.Value) > 4096 {
			return Snapshot{}, nil, errors.New("invalid native node")
		}
		ids[n.ID] = true
	}
	_, images, err := c.call(ctx, "computer_screenshot", map[string]any{})
	if err != nil {
		return Snapshot{}, nil, err
	}
	if len(images) != 1 {
		return Snapshot{}, nil, errors.New("native screenshot unavailable")
	}
	if err = c.check(ctx); err != nil {
		return Snapshot{}, nil, err
	}
	c.last = snap
	return snap, images, nil
}
func (c *Client) Act(ctx context.Context, snapshot, ref, action, value string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	prior := c.last
	c.last = Snapshot{} // one-use even if rejected or outcome uncertain
	if snapshot == "" || snapshot != prior.ID {
		return errors.New("fresh native snapshot required")
	}
	found := false
	for _, n := range prior.Nodes {
		if n.ID == ref {
			found = true
		}
	}
	if !found {
		return errors.New("native element not present in current snapshot")
	}
	if action != "press" && action != "focus" && action != "set_value" {
		return errors.New("unsupported native accessibility action")
	}
	if len(value) > 4096 || strings.ContainsRune(value, 0) || (action != "set_value" && value != "") {
		return errors.New("invalid native value")
	}
	if err := c.check(ctx); err != nil {
		return err
	}
	_, _, err := c.call(ctx, "computer_accessibility_act", map[string]any{"snapshot_id": snapshot, "element_id": ref, "action": action, "value": value})
	if err != nil {
		return err
	}
	return c.check(ctx)
}
func (c *Client) Close() error {
	c.closeOnce.Do(func() {
		if c.in != nil {
			_ = c.in.Close()
		}
		if c.done != nil {
			select {
			case c.closeErr = <-c.done:
			case <-time.After(3 * time.Second):
				_ = c.cmd.Process.Kill()
				<-c.done
				c.closeErr = errors.New("native MCP cleanup forced; last operation outcome unverified")
			}
		}
		if c.owned != nil {
			c.closeErr = errors.Join(c.closeErr, checkHostCleanup(context.Background(), c.owned))
		}
		if c.lease != nil {
			c.closeErr = errors.Join(c.closeErr, c.lease.Close())
		}
	})
	return c.closeErr
}
