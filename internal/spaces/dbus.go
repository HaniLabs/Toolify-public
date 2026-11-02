package spaces

import (
	"bufio"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// DBusMethod is host-selected authority, never supplied by saved program input.
// The supported wire contract is exactly one string in and a JSON string out.
// ReadOnlyAssurance is an owner assertion, not a property enforced by D-Bus.
type DBusMethod struct {
	BusName           string `json:"bus_name"`
	ObjectPath        string `json:"object_path"`
	Interface         string `json:"interface"`
	Member            string `json:"member"`
	ReadOnlyAssurance string `json:"read_only_assurance"`
	MaxInputBytes     int    `json:"max_input_bytes"`
	MaxOutputBytes    int    `json:"max_output_bytes"`
	MaxCalls          int    `json:"max_calls"`
}

var dbusDotted = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)+$`)
var dbusMember = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
var dbusPath = regexp.MustCompile(`^(/([A-Za-z0-9_]+(/([A-Za-z0-9_]+))*))?$`)

func (m DBusMethod) Validate() error {
	if len(m.BusName) > 255 || !dbusDotted.MatchString(m.BusName) || m.BusName == "org.freedesktop.DBus" || len(m.Interface) > 255 || !dbusDotted.MatchString(m.Interface) || len(m.Member) > 255 || !dbusMember.MatchString(m.Member) || m.ObjectPath == "" || len(m.ObjectPath) > 512 || (m.ObjectPath != "/" && !dbusPath.MatchString(m.ObjectPath)) || len(strings.TrimSpace(m.ReadOnlyAssurance)) < 20 || len(m.ReadOnlyAssurance) > 1000 || m.MaxInputBytes < 1 || m.MaxInputBytes > 4096 || m.MaxOutputBytes < 2 || m.MaxOutputBytes > 65536 || m.MaxCalls < 1 || m.MaxCalls > 32 {
		return errors.New("D-Bus requires a fixed well-known name/path/interface/member, owner read-only assurance and bounded string-to-JSON calls")
	}
	return nil
}

//go:embed dbus_call.py
var dbusCallProgram string

type DBusReply struct {
	Result       json.RawMessage `json:"result"`
	BusID        string          `json:"bus_id"`
	Owner        string          `json:"owner"`
	ProcessID    int             `json:"pid"`
	ProcessStart string          `json:"start_ticks"`
	Epoch        float64         `json:"epoch"`
}
type dbusCallFrame struct {
	DBusReply
	Kind      string `json:"kind"`
	ID        int    `json:"id"`
	Failed    bool   `json:"failed"`
	HelperPID int    `json:"helper_pid"`
}
type DBusClient struct {
	Ready     DBusReply
	HelperPID int
	method    DBusMethod
	binding   Binding
	cmd       *exec.Cmd
	in        io.WriteCloser
	out       io.ReadCloser
	owned     *Ownership
	frames    chan dbusCallFrame
	done      chan struct{}
	mu        sync.Mutex // serializes requests
	state     sync.Mutex
	err       error
	final     bool
	calls     int
	once      sync.Once
	closed    bool
}

func StartDBus(ctx context.Context, cfg Config, target Target, binding Binding, method DBusMethod, record func(*Ownership) error) (c *DBusClient, err error) {
	if err = method.Validate(); err != nil {
		return nil, err
	}
	if record == nil || binding.Space != target.Name || binding.ProcessID <= 1 || !bootID.MatchString(binding.BootID) || binding.ProcessStart == "" {
		return nil, errors.New("D-Bus requires attested Space binding and durable process ownership")
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	cmd, err := ObserverCommand(cfg, target, dbusCallProgram)
	if err != nil {
		return nil, err
	}
	c = &DBusClient{method: method, binding: binding, cmd: cmd, frames: make(chan dbusCallFrame, 4), done: make(chan struct{})}
	c.in, err = cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	c.out, err = cmd.StdoutPipe()
	if err != nil {
		c.in.Close()
		return nil, err
	}
	if err = cmd.Start(); err != nil {
		c.in.Close()
		c.out.Close()
		return nil, err
	}
	go c.read()
	defer func() {
		if err != nil {
			err = errors.Join(err, c.Close())
			c = nil
		}
	}()
	c.owned, err = ObserverIdentity(cmd, cfg, target)
	if err != nil {
		return c, err
	}
	if err = record(c.owned); err != nil {
		return c, err
	}
	raw, _ := json.Marshal(map[string]any{"method": method, "binding": map[string]any{"process_id": binding.ProcessID, "process_start": binding.ProcessStart, "boot_id": binding.BootID}})
	if _, err = c.in.Write(append(raw, '\n')); err != nil {
		return c, err
	}
	startup, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	row, e := c.next(startup)
	if e != nil {
		return c, e
	}
	if row.Kind != "ready" || row.ProcessID != binding.ProcessID || row.ProcessStart != binding.ProcessStart || !regexp.MustCompile(`^[a-f0-9]{32}$`).MatchString(row.BusID) || !regexp.MustCompile(`^:[0-9]+\.[0-9]+$`).MatchString(row.Owner) || row.HelperPID <= 1 {
		return c, errors.New("invalid D-Bus readiness binding")
	}
	c.Ready = row.DBusReply
	c.HelperPID = row.HelperPID
	return c, nil
}
func (c *DBusClient) read() {
	defer close(c.done)
	scan := bufio.NewScanner(c.out)
	scan.Buffer(make([]byte, 4096), 512<<10)
	for scan.Scan() {
		var row dbusCallFrame
		if json.Unmarshal(scan.Bytes(), &row) != nil {
			c.fail(errors.New("invalid D-Bus transport frame"))
			break
		}
		if row.Kind == "closed" {
			c.state.Lock()
			c.final = true
			if row.Failed {
				c.err = errors.Join(c.err, errors.New("D-Bus transport failed"))
			}
			c.state.Unlock()
			continue
		}
		select {
		case c.frames <- row:
		default:
			c.fail(errors.New("D-Bus reply queue overflow"))
			c.cmd.Process.Kill()
		}
	}
	if scan.Err() != nil {
		c.fail(errors.New("D-Bus transport read failed"))
		c.cmd.Process.Kill()
	}
	// A malformed stream must not leave an unread producer blocked on stdout.
	c.in.Close()
	c.out.Close()
	waitErr := c.cmd.Wait()
	c.state.Lock()
	defer c.state.Unlock()
	c.err = errors.Join(c.err, waitErr)
	if !c.final {
		c.err = errors.Join(c.err, &CleanupError{Err: errors.New("D-Bus transport closed without guest drain acknowledgement")})
	}
}
func (c *DBusClient) fail(err error) {
	c.state.Lock()
	defer c.state.Unlock()
	c.err = errors.Join(c.err, err)
}
func (c *DBusClient) next(ctx context.Context) (dbusCallFrame, error) {
	select {
	case row := <-c.frames:
		if row.Kind == "error" {
			return row, errors.New("D-Bus call or binding failed")
		}
		return row, nil
	case <-ctx.Done():
		return dbusCallFrame{}, ctx.Err()
	case <-c.done:
		// A valid final reply can precede process exit in the same read batch.
		select {
		case row := <-c.frames:
			return row, nil
		default:
		}
		return dbusCallFrame{}, errors.New("D-Bus transport ended")
	}
}
func (c *DBusClient) Call(ctx context.Context, value string) (DBusReply, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !utf8.ValidString(value) || strings.ContainsRune(value, 0) || len(value) > c.method.MaxInputBytes {
		return DBusReply{}, errors.New("bounded UTF-8 string required")
	}
	c.state.Lock()
	closed := c.closed
	prior := c.err
	c.state.Unlock()
	if closed || prior != nil || c.calls >= c.method.MaxCalls {
		return DBusReply{}, errors.New("D-Bus transport closed, failed or budget exhausted")
	}
	if err := ctx.Err(); err != nil {
		return DBusReply{}, err
	}
	c.calls++
	id := c.calls
	raw, _ := json.Marshal(map[string]any{"id": id, "value": value})
	if _, err := c.in.Write(append(raw, '\n')); err != nil {
		return DBusReply{}, err
	}
	bounded, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	row, err := c.next(bounded)
	if err != nil {
		c.fail(err)
		return DBusReply{}, errors.Join(err, c.Close())
	}
	if row.Kind != "reply" || row.ID != id || row.BusID != c.Ready.BusID || row.Owner != c.Ready.Owner || row.ProcessID != c.binding.ProcessID || row.ProcessStart != c.binding.ProcessStart || row.Epoch <= 0 || len(row.Result) > c.method.MaxOutputBytes || !json.Valid(row.Result) || len(row.Result) < 2 || (row.Result[0] != '{' && row.Result[0] != '[') {
		err = errors.New("D-Bus reply binding or contract mismatch")
		c.fail(err)
		return DBusReply{}, errors.Join(err, c.Close())
	}
	if err = ctx.Err(); err != nil {
		return DBusReply{}, errors.Join(err, c.Close())
	}
	return row.DBusReply, nil
}
func (c *DBusClient) Close() error {
	c.once.Do(func() {
		c.state.Lock()
		c.closed = true
		c.state.Unlock()
		c.in.Close()
		select {
		case <-c.done:
		case <-time.After(12 * time.Second):
			c.cmd.Process.Kill()
			c.out.Close()
			<-c.done
			c.fail(&CleanupError{Err: errors.New("D-Bus client forced stop; guest drain unverified")})
		}
		if c.owned != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			err := VerifyObserverExit(ctx, c.owned)
			cancel()
			if err != nil {
				c.fail(&CleanupError{Err: err})
			}
		}
	})
	c.state.Lock()
	defer c.state.Unlock()
	return c.err
}
