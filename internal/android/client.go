// Package android adapts the pinned Cua SDK bridge; Cua owns device interaction.
package android

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"sync"
	"time"
)

type CleanupError struct{ Err error }

func (e *CleanupError) Error() string { return "Android cleanup unverified: " + e.Err.Error() }
func (e *CleanupError) Unwrap() error { return e.Err }

// Client exposes the same bounded device API for local helpers and SSH control.
// A remote client never interprets a host PID as a local process.
func RemoteClient(control *RemoteControl) *Client {
	if control == nil {
		return nil
	}
	return &Client{remote: control, Binding: control.Binding}
}

type Client struct {
	remote    *RemoteControl
	cmd       *exec.Cmd
	in        io.WriteCloser
	out       *bufio.Scanner
	done      chan struct{}
	waitErr   error
	mu        sync.Mutex
	closeOnce sync.Once
	closeErr  error
	Binding   map[string]any
}

func Start(ctx context.Context, python, bridge, state, pkg string) (*Client, error) {
	return start(ctx, python, bridge, state, pkg)
}

// StartAttached never starts or stops an ADB server or device. The helper
// selects an authorized USB transport and holds a device-wide installation lease.
func StartAttached(ctx context.Context, python, bridge, state, pkg, address, serial string) (*Client, error) {
	return start(ctx, python, bridge, state, pkg, address, serial)
}
func VerifyAttachedCleanup(ctx context.Context, python, bridge, state, serial string) (*Client, error) {
	bounded, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	return start(bounded, python, bridge, "--verify-cleanup", state, serial)
}
func (c *Client) Done() <-chan struct{} {
	if c.remote != nil {
		return c.remote.Done()
	}
	return c.done
}

// VerifyCleanup holds the adapter host lock until Close; it never starts a device.
func VerifyCleanup(ctx context.Context, python, bridge, state string) (*Client, error) {
	bounded, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	return start(bounded, python, bridge, "--verify-cleanup", state)
}

func (c *Client) Alive() bool {
	if c.remote != nil {
		return c.remote.Alive()
	}
	select {
	case <-c.done:
		return false
	default:
		return true
	}
}

func start(ctx context.Context, python, bridge string, args ...string) (*Client, error) {
	return startConfigured(ctx, python, bridge, map[string]any{"start": true}, args...)
}
func startConfigured(ctx context.Context, python, bridge string, config map[string]any, args ...string) (*Client, error) {
	cmd := exec.Command(python, append([]string{"-u", bridge}, args...)...)
	configureProcess(cmd)
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err = cmd.Start(); err != nil {
		return nil, err
	}
	scan := bufio.NewScanner(out)
	scan.Buffer(make([]byte, 4096), 8<<20)
	c := &Client{cmd: cmd, in: in, out: scan, done: make(chan struct{})}
	go func() { c.waitErr = cmd.Wait(); close(c.done) }()
	if len(args) > 0 && args[0] != "--verify-cleanup" {
		// Before this handshake no runtime command is admitted. Do not signal
		// a just-spawned Python process whose cleanup handler is not installed.
		bootstrap, stopBootstrap := context.WithTimeout(context.Background(), 10*time.Second)
		ready, handshakeErr := c.read(bootstrap)
		stopBootstrap()
		if handshakeErr == nil && ready["lifecycle"] != "cancellation-ready-v1" {
			handshakeErr = errors.New("Android startup handshake unavailable")
		}
		if handshakeErr == nil {
			handshakeErr = ctx.Err()
		}
		if handshakeErr != nil {
			closeErr := c.Close()
			if closeErr != nil {
				return nil, errors.Join(handshakeErr, &CleanupError{closeErr})
			}
			return nil, handshakeErr
		}
		admission, _ := json.Marshal(config)
		if _, err = c.in.Write(append(admission, '\n')); err != nil {
			closeErr := c.Close()
			if closeErr != nil {
				return nil, errors.Join(err, &CleanupError{closeErr})
			}
			return nil, err
		}
	}
	startup, cancel := context.WithTimeout(ctx, 360*time.Second)
	defer cancel()
	c.Binding, err = c.read(startup)
	if err != nil {
		closeErr := c.Close()
		if closeErr != nil {
			return nil, errors.Join(err, &CleanupError{closeErr})
		}
		return nil, err
	}
	return c, nil
}
func (c *Client) read(ctx context.Context) (map[string]any, error) {
	type reply struct {
		result map[string]any
		err    error
	}
	ready := make(chan reply, 1)
	go func() {
		if !c.out.Scan() {
			err := c.out.Err()
			if err == nil {
				err = errors.New("Android bridge closed")
			}
			ready <- reply{err: err}
			return
		}
		var r struct {
			Result map[string]any `json:"result"`
			Error  string         `json:"error"`
		}
		err := json.Unmarshal(c.out.Bytes(), &r)
		if r.Error != "" {
			err = errors.New(r.Error)
		}
		if err == nil && r.Result == nil {
			err = errors.New("Android bridge returned no result")
		}
		ready <- reply{r.Result, err}
	}()
	select {
	case r := <-ready:
		return r.result, r.err
	case <-ctx.Done():
		c.interrupt()
		closeErr := c.Close()
		<-ready // process/pipe closure settles the only reader before another call
		return nil, errors.Join(ctx.Err(), closeErr)
	}
}
func (c *Client) Call(ctx context.Context, tool string, arguments map[string]any) (map[string]any, error) {
	if c.remote != nil {
		return c.remote.Call(ctx, tool, arguments)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	data, err := json.Marshal(map[string]any{"tool": tool, "arguments": arguments})
	if err != nil {
		return nil, err
	}
	if len(data) > 32000 {
		return nil, errors.New("Android request exceeds limit")
	}
	if _, err = c.in.Write(append(data, '\n')); err != nil {
		return nil, err
	}
	bounded, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	return c.read(bounded)
}
func (c *Client) Close() error {
	if c.remote != nil {
		return c.remote.Close()
	}
	c.closeOnce.Do(func() {
		c.in.Close()
		select {
		case <-c.done:
			c.closeErr = c.waitErr
			var exit *exec.ExitError
			if errors.As(c.closeErr, &exit) && (exit.ExitCode() == 74 || exit.ExitCode() == 75) {
				c.closeErr = nil
			}
		case <-time.After(40 * time.Second):
			forceProcess(c.cmd)
			<-c.done
			c.closeErr = errors.New("Android cleanup forced; persistent state and trailing evidence unverified")
		}
	})
	return c.closeErr
}
