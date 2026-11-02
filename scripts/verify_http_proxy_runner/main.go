// Internal collector verification harness; not a product API or device host.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/collector"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, "HTTP collector verification failed:", e)
		os.Exit(1)
	}
}
func run() error {
	root, e := os.Getwd()
	if e != nil {
		return e
	}
	scan := bufio.NewScanner(os.Stdin)
	scan.Buffer(make([]byte, 4096), 8192)
	if !scan.Scan() {
		return nil
	}
	var cfg struct {
		State  string                    `json:"state"`
		Config collector.HTTPProxyConfig `json:"config"`
	}
	if e = json.Unmarshal(scan.Bytes(), &cfg); e != nil {
		return e
	}
	store, e := evidence.New(filepath.Join(cfg.State, "evidence"))
	if e != nil {
		return e
	}
	run := evidence.ID()
	pid := 0
	c := &collector.HTTPProxy{Scope: collector.Scope{RunID: run, AccountID: "fixture", EnvironmentID: "network"}, Store: store, Python: filepath.Join(root, "work/mitmproxy/venv/bin/python"), Helper: filepath.Join(root, "integrations/network/mitm_capture.py"), Config: cfg.Config, OnOwnership: func(p int) error {
		pid = p
		raw, _ := json.Marshal(map[string]any{"helper_pid": p})
		return os.WriteFile(filepath.Join(cfg.State, "ownership.json"), raw, 0600)
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if e = c.Start(ctx); e != nil {
		return e
	}
	defer c.Stop()
	out := json.NewEncoder(os.Stdout)
	if e = out.Encode(map[string]any{"listen": c.Listen, "helper_pid": pid, "run_id": run}); e != nil {
		return e
	}
	for scan.Scan() {
		var cmd struct{ Op, ID string }
		if e = json.Unmarshal(scan.Bytes(), &cmd); e != nil {
			return e
		}
		var reply any
		switch cmd.Op {
		case "begin":
			c.BeginAction(cmd.ID)
			reply = true
		case "end":
			c.EndAction(cmd.ID)
			reply = true
		case "events":
			reply, e = store.Search("fixture", evidence.Query{RunID: run, Limit: 200})
			if e != nil {
				return e
			}
		case "raw":
			found := false
			rows, readErr := store.Search("fixture", evidence.Query{RunID: run, Limit: 200})
			if readErr != nil {
				return readErr
			}
			for _, ev := range rows {
				if ev.ID == cmd.ID {
					raw, err := store.Raw("fixture", run, ev.Artifact)
					if err != nil {
						return err
					}
					reply = json.RawMessage(raw)
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("event missing")
			}
		case "stop":
			coverage, err := c.Stop()
			if err != nil {
				return err
			}
			return out.Encode(map[string]any{"coverage": coverage})
		default:
			return fmt.Errorf("unknown verifier command")
		}
		if e = out.Encode(reply); e != nil {
			return e
		}
	}
	_, e = c.Stop()
	return e
}
