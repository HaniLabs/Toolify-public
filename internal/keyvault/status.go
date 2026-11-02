// Package keyvault queries the separately installed Cua credential provider and
// coordinates bound login attempts. It does not embed a vault or acquire secrets.
package keyvault

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

type Config struct{ Binary, Home string }

type Report struct {
	CheckedAt        time.Time `json:"checked_at"`
	Status           string    `json:"status"`
	Reason           string    `json:"reason,omitempty"`
	Version          string    `json:"version,omitempty"`
	Initialized      *bool     `json:"initialized"`
	Unlocked         *bool     `json:"unlocked"`
	Disabled         *bool     `json:"disabled"`
	ServerVerified   *bool     `json:"server_verified"`
	CallerFirstParty *bool     `json:"caller_first_party"`
	RequestsReady    bool      `json:"requests_ready"`
	LoginIntegrated  bool      `json:"login_integrated"`
	Scope            string    `json:"scope"`
}

type limitedOutput struct {
	data     []byte
	overflow bool
}

func (b *limitedOutput) Write(p []byte) (int, error) {
	if len(p) > 16384-len(b.data) {
		b.overflow = true
		return 0, errors.New("provider output limit")
	}
	b.data = append(b.data, p...)
	return len(p), nil
}

// Check performs only `cua --json keyvault status`. The installed Cua CLI
// verifies its daemon's signature; this service trusts the owner's configured
// executable, not a caller-supplied command or a path found on PATH.
func Check(ctx context.Context, cfg Config) Report {
	r := Report{CheckedAt: time.Now().UTC(), Status: "unconfigured", Scope: "Read-only status from the configured Cua Keyvault CLI and existing daemon. No daemon start, vault setup/unlock, imports, approvals, credential reads or login. Requests readiness does not verify a saved login, account identity, browser binding or authentication transfer."}
	if cfg.Binary == "" && cfg.Home == "" {
		return r
	}
	r.Status = "unavailable"
	if runtime.GOOS != "darwin" {
		r.Reason = "platform_unverified"
		return r
	}
	if !filepath.IsAbs(cfg.Binary) || !filepath.IsAbs(cfg.Home) {
		r.Reason = "invalid_configuration"
		return r
	}
	home, err := filepath.EvalSymlinks(cfg.Home)
	if err != nil {
		r.Reason = "invalid_configuration"
		return r
	}
	info, err := os.Stat(home)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		r.Reason = "private_home_required"
		return r
	}
	binary, err := filepath.EvalSymlinks(cfg.Binary)
	if err != nil {
		r.Reason = "cli_unavailable"
		return r
	}
	info, err = os.Stat(binary)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		r.Reason = "cli_unavailable"
		return r
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "--json", "keyvault", "status")
	for _, v := range os.Environ() {
		if !strings.HasPrefix(v, "CUA_") {
			cmd.Env = append(cmd.Env, v)
		}
	}
	// Explicitly disable implicit forwarding to another installed Spaces CLI.
	// The configured executable either includes Keyvault or reports unavailable.
	cmd.Env = append(cmd.Env, "CUA_HOME="+home, "CUA_TELEMETRY=0", "CUA_SPACES_CLI="+binary)
	cmd.WaitDelay = time.Second
	output := &limitedOutput{}
	cmd.Stdout = output
	// Stderr and unknown JSON fields can contain paths or user metadata.
	if err = cmd.Run(); err != nil || ctx.Err() != nil || output.overflow {
		r.Reason = "status_query_failed"
		return r
	}
	var value struct {
		Version          string `json:"version"`
		Initialized      *bool  `json:"initialized"`
		Unlocked         *bool  `json:"unlocked"`
		Disabled         *bool  `json:"disabled"`
		ServerVerified   *bool  `json:"server_verified"`
		CallerFirstParty *bool  `json:"caller_first_party"`
	}
	d := json.NewDecoder(bytes.NewReader(output.data))
	if d.Decode(&value) != nil || d.Decode(new(any)) != io.EOF || value.Version != "0.7.0" || value.Initialized == nil || value.Unlocked == nil || value.Disabled == nil || value.ServerVerified == nil || value.CallerFirstParty == nil || *value.Unlocked && !*value.Initialized {
		r.Reason = "status_contract_unverified"
		return r
	}
	r.Version = value.Version
	r.Initialized = value.Initialized
	r.Unlocked = value.Unlocked
	r.Disabled = value.Disabled
	r.ServerVerified = value.ServerVerified
	r.CallerFirstParty = value.CallerFirstParty
	if !*value.ServerVerified {
		r.Reason = "server_unverified"
		return r
	}
	if !*value.CallerFirstParty {
		r.Reason = "caller_unverified"
		return r
	}
	r.Status = "observed"
	switch {
	case *value.Disabled:
		r.Reason = "vault_disabled"
	case !*value.Initialized:
		r.Reason = "vault_uninitialized"
	case !*value.Unlocked:
		r.Reason = "vault_locked"
	default:
		r.RequestsReady = true
	}
	return r
}
