// Package cua adapts the released Cua Driver MCP process; it implements no UI automation.
package cua

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/jsonvalue"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/keyvault"
)

type Client struct {
	closeOnce     sync.Once
	closeErr      error
	cmd           *exec.Cmd
	in            io.WriteCloser
	out           *bufio.Scanner
	mu            sync.Mutex
	id            int
	space         string
	ownerPID      int
	loginProvider keyvault.Config
	beforeClose   func() error
	afterClose    func() error
}

func Start(ctx context.Context, binary string) (*Client, error) {
	lifetime, release := browserProcessContext(ctx, browserCancelGrace)
	c, err := startClient(lifetime, binary, true, "mcp", "--direct")
	if err != nil {
		release()
		return nil, err
	}
	c.afterClose = func() error { release(); return nil }
	if err := ctx.Err(); err != nil {
		return nil, errors.Join(err, c.Close())
	}
	return c, nil
}

func startClient(ctx context.Context, binary string, grouped bool, args ...string) (*Client, error) {
	cmd := exec.CommandContext(ctx, binary, args...)
	if grouped {
		configureHostProbe(cmd)
	}
	cmd.Stderr = os.Stderr
	return startCommand(cmd, "0.37.0", nil)
}

func startCommand(cmd *exec.Cmd, version string, configure func(*Client)) (*Client, error) {
	in, e := cmd.StdinPipe()
	if e != nil {
		return nil, e
	}
	out, e := cmd.StdoutPipe()
	if e != nil {
		return nil, e
	}
	if e = cmd.Start(); e != nil {
		return nil, e
	}
	s := bufio.NewScanner(out)
	s.Buffer(make([]byte, 4096), 16<<20)
	c := &Client{cmd: cmd, in: in, out: s}
	if configure != nil {
		configure(c)
	}
	initResult, e := c.RPC("initialize", map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "workflow-program", "version": "0.1.0"}})
	if e != nil {
		c.Close()
		return nil, e
	}
	var info struct {
		ServerInfo struct {
			Version string `json:"version"`
		} `json:"serverInfo"`
	}
	if json.Unmarshal(initResult, &info) != nil || info.ServerInfo.Version != version {
		c.Close()
		return nil, fmt.Errorf("Cua runtime version is not the validated %s contract", version)
	}
	return c, nil
}

// Close lets Driver finish session cleanup on EOF. Killing immediately after
// end_session can interrupt its browser/profile cleanup. Force termination is a
// bounded fallback for an unresponsive runtime, not the normal path.
func (c *Client) Close() error {
	c.closeOnce.Do(func() {
		var hookErr error
		if c.beforeClose != nil {
			hookErr = c.beforeClose()
		}
		c.in.Close()
		done := make(chan error, 1)
		go func() { done <- c.cmd.Wait() }()
		select {
		case c.closeErr = <-done:
		case <-time.After(3 * time.Second):
			if c.cmd.Process != nil {
				if c.cmd.Cancel != nil {
					c.cmd.Cancel()
				} else {
					c.cmd.Process.Kill()
				}
			}
			c.closeErr = <-done
		}
		if c.afterClose != nil {
			hookErr = errors.Join(hookErr, c.afterClose())
		}
		c.closeErr = errors.Join(c.closeErr, hookErr)
	})
	return c.closeErr
}

func (c *Client) RPC(method string, params any) (json.RawMessage, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.id++
	b, e := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": c.id, "method": method, "params": params})
	if e != nil {
		return nil, e
	}
	if _, e = c.in.Write(append(b, '\n')); e != nil {
		return nil, e
	}
	for c.out.Scan() {
		var r struct {
			ID     int             `json:"id"`
			Result json.RawMessage `json:"result"`
			Error  any             `json:"error"`
		}
		if e = json.Unmarshal(c.out.Bytes(), &r); e != nil {
			return nil, e
		}
		if r.ID != c.id {
			continue
		}
		if r.Error != nil {
			return nil, fmt.Errorf("Cua RPC: %v", r.Error)
		}
		return r.Result, nil
	}
	if e = c.out.Err(); e != nil {
		return nil, e
	}
	return nil, io.ErrUnexpectedEOF
}
func (c *Client) Call(name string, args map[string]any) (map[string]any, error) {
	data, _, err := c.CallMedia(name, args)
	return data, err
}

type Image struct {
	Data     string `json:"data"`
	MimeType string `json:"mimeType"`
}

func (c *Client) CallMedia(name string, args map[string]any) (map[string]any, []Image, error) {
	tool, arguments := name, args
	if c.space != "" {
		tool = "call_tool"
		arguments = map[string]any{"space": c.space, "service": "driver", "tool": name, "arguments": args}
	}
	raw, e := c.RPC("tools/call", map[string]any{"name": tool, "arguments": arguments})
	if e != nil {
		return nil, nil, e
	}
	return decodeCallMedia(name, raw)
}
func decodeCallMedia(name string, raw []byte) (map[string]any, []Image, error) {
	if err := jsonvalue.ValidateStringEncoding(raw); err != nil {
		return nil, nil, errors.New("Cua returned invalid JSON string encoding")
	}
	var r struct {
		IsError    bool           `json:"isError"`
		Structured map[string]any `json:"structuredContent"`
		Content    []struct {
			Type     string `json:"type"`
			Text     string `json:"text"`
			Data     string `json:"data"`
			MimeType string `json:"mimeType"`
		} `json:"content"`
	}
	if e := json.Unmarshal(raw, &r); e != nil {
		return nil, nil, e
	}
	if r.IsError {
		return r.Structured, nil, fmt.Errorf("Cua %s returned a tool error", name)
	}
	if r.Structured["effect"] == "refused" {
		detail, _ := r.Structured["error"].(map[string]any)
		return r.Structured, nil, fmt.Errorf("Cua %s refused: %v", name, detail["code"])
	}
	images := []Image{}
	for _, v := range r.Content {
		if v.Type == "image" {
			images = append(images, Image{Data: v.Data, MimeType: v.MimeType})
		}
	}
	if r.Structured != nil {
		return r.Structured, images, nil
	}
	for _, v := range r.Content {
		if v.Type == "text" {
			text := []byte(v.Text)
			// Plain non-JSON text remains a fallback candidate exactly as before.
			// Check JSON objects before decoding their strings into a map, since
			// encoding/json would otherwise replace lone escaped surrogates.
			if trimmed := bytes.TrimSpace(text); len(trimmed) > 0 && trimmed[0] == '{' && json.Valid(trimmed) {
				if err := jsonvalue.ValidateStringEncoding(trimmed); err != nil {
					return nil, nil, errors.New("Cua returned invalid nested JSON string encoding")
				}
			}
			var data map[string]any
			if json.Unmarshal(text, &data) == nil {
				return data, images, nil
			}
		}
	}
	return nil, nil, errors.New("Cua returned no structured result")
}
