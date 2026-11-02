package cua

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// HostReport is a point-in-time diagnostic, not admission to a desktop adapter.
// The browser transport uses --direct; macOS app-daemon grants never imply that
// the invoking host has the same permissions.
type HostReport struct {
	CheckedAt            time.Time        `json:"checked_at"`
	Platform             string           `json:"platform"`
	Architecture         string           `json:"architecture"`
	ReadOnly             bool             `json:"read_only"`
	DriverStatus         string           `json:"driver_status"`
	DriverVersion        string           `json:"driver_version,omitempty"`
	RequiredVersion      string           `json:"required_driver_version"`
	Permissions          PermissionReport `json:"app_daemon_permissions"`
	BrowserRuntime       string           `json:"browser_runtime"`
	NativeDesktopAdapter bool             `json:"native_desktop_adapter"`
}
type PermissionReport struct {
	Status          string `json:"status"`
	DaemonRunning   *bool  `json:"daemon_running"`
	Accessibility   *bool  `json:"accessibility"`
	ScreenRecording *bool  `json:"screen_recording"`
	CaptureVerified bool   `json:"capture_verified"`
	Reason          string `json:"reason"`
}

// CheckHost deliberately runs only --version and permissions status --json.
// It never starts MCP/serve, launches an app or requests a permission prompt.
func CheckHost(ctx context.Context, binary string) HostReport {
	r := HostReport{CheckedAt: time.Now().UTC(), Platform: runtime.GOOS, Architecture: runtime.GOARCH, ReadOnly: true, DriverStatus: "unavailable", RequiredVersion: "0.37.0", BrowserRuntime: "direct host process; app-daemon permissions do not establish browser or native adapter readiness", Permissions: PermissionReport{Status: "unknown", Reason: "Driver version could not be verified"}}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	raw, err := hostCommand(ctx, binary, "--version")
	if err != nil {
		return r
	}
	if strings.TrimSpace(string(raw)) != "cua-driver 0.37.0" {
		r.DriverStatus = "unsupported_version"
		r.Permissions.Reason = "Configured Driver does not match the validated version"
		return r
	}
	r.DriverStatus = "ready"
	r.DriverVersion = "0.37.0"
	if runtime.GOOS != "darwin" {
		r.Permissions = PermissionReport{Status: "unsupported", Reason: "This diagnostic supports macOS app-daemon permissions only"}
		return r
	}
	raw, err = hostCommand(ctx, binary, "permissions", "status", "--json")
	if err != nil {
		r.Permissions = PermissionReport{Status: "unknown", Reason: "Read-only permission probe failed or timed out"}
		return r
	}
	r.Permissions = parsePermissions(raw)
	return r
}
func parsePermissions(raw []byte) PermissionReport {
	unknown := PermissionReport{Status: "unknown", Reason: "App-daemon permission status is unavailable; run the supported permission grant flow locally"}
	var p struct {
		Status          string `json:"status"`
		DaemonRunning   *bool  `json:"daemon_running"`
		Accessibility   *bool  `json:"accessibility"`
		ScreenRecording *bool  `json:"screen_recording"`
		Source          struct {
			Attribution string `json:"attribution"`
			Direct      bool   `json:"direct_runtime"`
			Embedded    bool   `json:"embedded"`
		} `json:"source"`
	}
	if json.Unmarshal(raw, &p) != nil {
		return unknown
	}
	if p.Status == "unknown" {
		unknown.DaemonRunning = p.DaemonRunning
		return unknown
	}
	if p.Source.Attribution != "driver-daemon" || p.Source.Direct || p.Source.Embedded || p.Accessibility == nil || p.ScreenRecording == nil {
		return unknown
	}
	running := true
	r := PermissionReport{Status: "missing", DaemonRunning: &running, Accessibility: p.Accessibility, ScreenRecording: p.ScreenRecording, Reason: "CuaDriver app requires local macOS permission approval"}
	if *p.Accessibility && *p.ScreenRecording {
		r.Status = "granted"
		r.Reason = "App-daemon grants observed; live capture and native desktop integration remain unverified"
	}
	// This read-only command never performs the prompt-capable direct capture probe.
	return r
}

type probeOutput struct{ buffer bytes.Buffer }

func (b *probeOutput) Write(p []byte) (int, error) {
	if len(p) > 16384-b.buffer.Len() {
		return 0, errors.New("probe output too large")
	}
	return b.buffer.Write(p)
}
func hostCommand(ctx context.Context, binary string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, args...)
	configureHostProbe(cmd)
	var output probeOutput
	cmd.Stdout = &output
	cmd.Stderr = io.Discard
	cmd.WaitDelay = 250 * time.Millisecond
	if err := cmd.Run(); err != nil {
		return nil, errors.New("host probe unavailable")
	}
	return output.buffer.Bytes(), nil
}
