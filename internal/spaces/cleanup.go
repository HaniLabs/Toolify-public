package spaces

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/gofrs/flock"
)

const CleanupMethod = "local-linux-space-client-quiescence-v1"

// Ownership is private coordinator state saved before issuing any MCP request.
// It identifies the host connection process, not ownership of the guest or app.
type ObserverOwnership struct {
	PID          int    `json:"pid"`
	Identity     string `json:"identity"`
	ProcessGroup int    `json:"process_group"`
}
type Ownership struct {
	Observers    []ObserverOwnership `json:"observers,omitempty"`
	PID          int                 `json:"pid"`
	Identity     string              `json:"identity"`
	ProcessGroup int                 `json:"process_group"`
	Home         string              `json:"home"`
	StateDir     string              `json:"state_directory"`
	Binary       string              `json:"binary"`
	Target       Target              `json:"target"`
	HostOS       string              `json:"host_os"`
}
type CleanupError struct{ Err error }

func (e *CleanupError) Error() string { return "Linux client cleanup unverified: " + e.Err.Error() }
func (e *CleanupError) Unwrap() error { return e.Err }

type CleanupGuard struct {
	Proof map[string]any
	lease *flock.Flock
}

func (g *CleanupGuard) Close() error { return g.lease.Close() }

func canonicalConfig(cfg Config) (Config, error) {
	for _, p := range []string{cfg.Binary, cfg.Home, cfg.StateDir} {
		if !filepath.IsAbs(p) || strings.ContainsAny(p, "\x00\r\n") {
			return cfg, errors.New("absolute configured Cua CLI, home and sandbox-state paths required")
		}
	}
	var err error
	cfg.Home, err = filepath.EvalSymlinks(cfg.Home)
	if err != nil {
		return cfg, err
	}
	cfg.StateDir, err = filepath.EvalSymlinks(cfg.StateDir)
	if err != nil {
		return cfg, err
	}
	cfg.Binary = filepath.Clean(cfg.Binary)
	return cfg, nil
}
func acquireLease(cfg Config, target Target) (*flock.Flock, error) {
	dir := filepath.Join(cfg.Home, "workflow-leases")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte(target.Name))
	lock := flock.New(filepath.Join(dir, hex.EncodeToString(sum[:])+".lock"), flock.SetPermissions(0600))
	held, err := lock.TryLock()
	if err != nil {
		lock.Close()
		return nil, err
	}
	if !held {
		lock.Close()
		return nil, errors.New("Space already leased by another capture")
	}
	return lock, nil
}
func validOwnership(o *Ownership, cfg Config, target Target) bool {
	if o == nil || len(o.Observers) > 4 {
		return false
	}
	for _, p := range o.Observers {
		if p.PID <= 1 || p.ProcessGroup != p.PID || !strings.HasPrefix(p.Identity, strconv.Itoa(p.PID)+":") {
			return false
		}
	}
	return o != nil && o.PID > 1 && o.ProcessGroup == o.PID && strings.HasPrefix(o.Identity, strconv.Itoa(o.PID)+":") && o.Home == cfg.Home && o.StateDir == cfg.StateDir && o.Binary == cfg.Binary && o.Target == target && o.HostOS == runtime.GOOS
}

// VerifyCleanup performs host-only reads and holds the same cross-service Space
// lease until the coordinator persists its receipt. It never calls guest tools,
// terminates processes, stops the VM or asserts an application action outcome.
func VerifyCleanup(ctx context.Context, cfg Config, target Target, o *Ownership) (guard *CleanupGuard, err error) {
	if !CleanupSupported() {
		return nil, errors.New("Linux Space cleanup verification requires a supported macOS or Linux host")
	}
	if err = target.Validate(); err != nil {
		return nil, err
	}
	cfg, err = canonicalConfig(cfg)
	if err != nil {
		return nil, err
	}
	if !validOwnership(o, cfg, target) {
		return nil, errors.New("recorded matching Linux Space client ownership required; legacy or incomplete captures cannot be cleared")
	}
	lock, err := acquireLease(cfg, target)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			lock.Close()
		}
	}()
	if err = checkHostCleanup(ctx, o); err != nil {
		return nil, err
	}
	fingerprint := sha256.Sum256([]byte(cfg.Home + "\x00" + cfg.StateDir + "\x00" + target.Name))
	return &CleanupGuard{lease: lock, Proof: map[string]any{"method": CleanupMethod, "space": target.Name, "scope_fingerprint": hex.EncodeToString(fingerprint[:]), "client_process_id": o.PID, "client_process_group": o.ProcessGroup, "original_client_absent": true, "client_process_group_absent": true, "space_lease_held": true, "guest_untouched": true, "observer_processes_absent": true, "observer_count": len(o.Observers), "limitations": []string{"host client quiescence only; guest actions already dispatched may have effects that require fresh observation", "no action replay, app-state integrity or trailing-evidence completeness claim", "external Cua clients and processes escaping the owned group are outside this coordinator lease"}}}, nil
}
