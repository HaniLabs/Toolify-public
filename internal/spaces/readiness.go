package spaces

import (
	"context"
	"encoding/json"
	"strings"
	"time"
)

// Readiness is a point-in-time runtime diagnostic, not app admission or a lease.
// Only whitelisted fields are returned: Cua info can contain private endpoints.
type Readiness struct {
	CheckedAt      time.Time `json:"checked_at"`
	Status         string    `json:"status"`
	Reason         string    `json:"reason,omitempty"`
	Space          string    `json:"space"`
	CLIVersion     string    `json:"cli_version,omitempty"`
	RuntimeState   string    `json:"runtime_state"`
	DriverAttested bool      `json:"driver_attested"`
	RuntimeReady   bool      `json:"runtime_ready"`
	Recovery       string    `json:"recovery,omitempty"`
	Scope          string    `json:"scope"`
}

func CheckReadiness(ctx context.Context, cfg Config, target Target) Readiness {
	r := Readiness{CheckedAt: time.Now().UTC(), Status: "unconfigured", Space: target.Name, RuntimeState: "unknown", Scope: "Read-only Cua runtime query and, only when running, embedded Driver attestation. Sequential point-in-time observations; no app, account, window, lease or outcome verification. No start, resume, restart, deletion, input or desktop capture."}
	if target.Validate() != nil {
		r.Status, r.Reason = "unavailable", "invalid_target"
		return r
	}
	if cfg.Binary == "" || cfg.Home == "" || cfg.StateDir == "" {
		return r
	}
	r.Status = "unavailable"
	var err error
	if cfg, err = canonicalConfig(cfg); err != nil {
		r.Reason = "invalid_runtime_configuration"
		return r
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	query := func(limit int, args ...string) ([]byte, bool) {
		cmd := cfg.command(ctx, args...)
		out := &boundedBuffer{limit: limit}
		cmd.Stdout = out
		// Never return stderr, which may contain private paths or tokens.
		err := cmd.Run()
		return out.data, err == nil && ctx.Err() == nil
	}
	version, ok := query(128, "--version")
	if !ok || strings.TrimSpace(string(version)) != "cua 0.7.0" {
		r.Reason = "cli_version_unverified"
		return r
	}
	r.CLIVersion = "0.7.0"
	data, ok := query(256<<10, "sb", "info", target.Name, "--embedded", "--state-dir", cfg.StateDir, "--json")
	// runtime_type is an alternate Cua field; do not silently accept conflicts.
	var info runtimeInfo
	if !ok || json.Unmarshal(data, &info) != nil {
		r.Reason = "runtime_query_failed"
		return r
	}
	if !info.matches(target, true) {
		r.Reason = "runtime_contract_mismatch"
		return r
	}
	switch info.State {
	case "stopped":
		r.Status, r.RuntimeState, r.Reason = "observed", "stopped", "runtime_stopped"
		r.Recovery = "Pinned Cua CLI 0.7.0 cannot boot a stopped QEMU Space. Preserve the retained disk; recovery requires a separately verified runtime path. This diagnostic performs no recovery."
		return r
	case "suspended":
		r.Status, r.RuntimeState, r.Reason = "observed", "suspended", "runtime_suspended"
		r.Recovery = "Owner must resume the existing Space through Cua, then check again; this diagnostic does not resume it."
		return r
	case "running":
		r.RuntimeState = "running"
	default:
		r.Reason = "runtime_state_unknown"
		return r
	}
	data, ok = query(2<<20, "doctor", target.Name, "--effects", "none", "--only", "driver", "--embedded", "--state-dir", cfg.StateDir, "--json")
	var doctor struct {
		Checks []struct{ ID, Status, Message string } `json:"checks"`
	}
	if !ok || json.Unmarshal(data, &doctor) != nil {
		r.Reason = "driver_probe_failed"
		return r
	}
	versions := 0
	for _, check := range doctor.Checks {
		if check.ID == "driver.version" {
			versions++
			r.DriverAttested = check.Status == "pass" && check.Message == "linked cua-driver 0.38.0, image pins 0.38.0"
		}
	}
	if versions != 1 || !r.DriverAttested {
		r.DriverAttested = false
		r.Reason = "driver_version_unverified"
		return r
	}
	r.Status, r.RuntimeReady = "observed", true
	return r
}
