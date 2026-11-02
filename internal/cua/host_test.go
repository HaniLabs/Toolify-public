package cua

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestPermissionProbeDoesNotPromoteUnknownOrHostGrants(t *testing.T) {
	for _, raw := range []string{
		`{"status":"unknown","daemon_running":true,"accessibility":true,"screen_recording":true}`,
		`{"accessibility":true,"screen_recording":true,"source":{"attribution":"host"}}`,
		`{"accessibility":true,"screen_recording":true}`,
		`{"accessibility":true,"source":{"attribution":"driver-daemon"}}`,
		`{"accessibility":true,"screen_recording":true,"source":{"attribution":"driver-daemon","direct_runtime":true}}`,
		`{"accessibility":"true","screen_recording":true}`, `not JSON`,
	} {
		r := parsePermissions([]byte(raw))
		if r.Status != "unknown" || r.Accessibility != nil || r.ScreenRecording != nil || r.CaptureVerified {
			t.Fatal(raw, r)
		}
	}
	for _, tc := range []struct{ raw, status string }{
		{`{"accessibility":true,"screen_recording":true,"source":{"attribution":"driver-daemon"}}`, "granted"},
		{`{"accessibility":true,"screen_recording":false,"source":{"attribution":"driver-daemon"}}`, "missing"},
	} {
		r := parsePermissions([]byte(tc.raw))
		if r.Status != tc.status || r.CaptureVerified || r.DaemonRunning == nil || !*r.DaemonRunning {
			t.Fatal(r)
		}
	}
}
func TestHostProbeReadOnlyCommandContract(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell fixture")
	}
	dir := t.TempDir()
	binary := filepath.Join(dir, "driver")
	log := filepath.Join(dir, "calls")
	script := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '" + log + "'\ncase \"$*\" in\n --version) echo 'cua-driver 0.37.0';;\n 'permissions status --json') echo '{\"status\":\"unknown\",\"daemon_running\":true}';;\n *) exit 99;;\nesac\n"
	if err := os.WriteFile(binary, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	r := CheckHost(context.Background(), binary)
	if r.DriverStatus != "ready" || r.NativeDesktopAdapter || !r.ReadOnly || r.Permissions.CaptureVerified {
		t.Fatal(r)
	}
	calls, _ := os.ReadFile(log)
	want := "--version\n"
	if runtime.GOOS == "darwin" {
		want += "permissions status --json\n"
	}
	if string(calls) != want {
		t.Fatal(string(calls))
	}
	if err := os.WriteFile(binary, []byte("#!/bin/sh\necho 'secret unexpected output'\n"), 0700); err != nil {
		t.Fatal(err)
	}
	r = CheckHost(context.Background(), binary)
	raw, _ := json.Marshal(r)
	if r.DriverStatus != "unsupported_version" || strings.Contains(string(raw), "secret") {
		t.Fatal(string(raw))
	}
	r = CheckHost(context.Background(), filepath.Join(dir, "missing"))
	if r.DriverStatus != "unavailable" {
		t.Fatal(r)
	}
}
func TestProbeOutputCannotBypassLimitThroughReaderFrom(t *testing.T) {
	var output probeOutput
	// io.Copy would use an inherited bytes.Buffer.ReadFrom and bypass Write.
	if _, ok := any(&output).(io.ReaderFrom); ok {
		t.Fatal("unbounded ReaderFrom exposed")
	}
	if _, err := io.Copy(&output, strings.NewReader(strings.Repeat("x", 16385))); err == nil || output.buffer.Len() > 16384 {
		t.Fatal("output limit bypassed", err)
	}
}
func TestHostProbeCancellationAndOutputBound(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell fixture")
	}
	binary := filepath.Join(t.TempDir(), "driver")
	if err := os.WriteFile(binary, []byte("#!/bin/sh\nwhile :; do printf 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx'; done\n"), 0700); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err := hostCommand(context.Background(), binary, "--version")
	if err == nil || time.Since(start) > 5*time.Second {
		t.Fatal(err, time.Since(start))
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err = hostCommand(ctx, binary, "--version"); err == nil {
		t.Fatal("canceled probe ran")
	}
}
