package spaces

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func readinessFixture(t *testing.T, info, doctor, version string) (Config, string) {
	t.Helper()
	root := t.TempDir()
	marker := filepath.Join(root, "calls")
	for name, value := range map[string]string{"info": info, "doctor": doctor, "version": version} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	binary := filepath.Join(root, "cua-fixture")
	script := `#!/bin/sh
cd "$(dirname "$0")" || exit 1
printf '%s\n' "$*" >> calls
test -z "$CUA_DAEMON" || exit 2
test -z "$CUA_DAEMON_TOKEN" || exit 2
case "$1" in
 --version) cat version ;;
 sb) cat info ;;
 doctor) cat doctor ;;
 *) exit 3 ;;
esac
`
	if err := os.WriteFile(binary, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	return Config{Binary: binary, Home: root, StateDir: root}, marker
}

const readinessDoctor = `{"checks":[{"id":"driver.version","status":"pass","message":"linked cua-driver 0.38.0, image pins 0.38.0"}]}`

func TestReadinessRuntimeStatusAndPrivateFields(t *testing.T) {
	t.Setenv("CUA_DAEMON", "untrusted-address")
	t.Setenv("CUA_DAEMON_TOKEN", "private-token")
	for _, state := range []string{"running", "stopped", "suspended", "invented"} {
		t.Run(state, func(t *testing.T) {
			info := `{"id":"local:test","name":"test","kind":"vm","runtime":"qemu","runtime_type":"qemu","state":"` + state + `","status":"` + state + `","endpoints":{"private":"private-token"}}`
			cfg, marker := readinessFixture(t, info, readinessDoctor, "cua 0.7.0\n")
			r := CheckReadiness(context.Background(), cfg, Target{"local:test", "Form"})
			if r.RuntimeReady != (state == "running") || r.DriverAttested != (state == "running") {
				t.Fatal(r)
			}
			calls, _ := os.ReadFile(marker)
			if strings.Contains(string(calls), "doctor") != (state == "running") {
				t.Fatal("guest probe on non-running Space", string(calls))
			}
			if state == "invented" {
				if r.Status != "unavailable" || r.RuntimeState != "unknown" {
					t.Fatal(r)
				}
			} else if r.RuntimeState != state || r.Status != "observed" {
				t.Fatal(r)
			}
			b, _ := json.Marshal(r)
			if strings.Contains(string(b), "private-token") || strings.Contains(string(b), cfg.Home) {
				t.Fatal("private runtime output escaped")
			}
			if state == "stopped" && (r.Reason != "runtime_stopped" || r.Recovery == "") {
				t.Fatal(r)
			}
		})
	}
}

func TestReadinessContractRefusals(t *testing.T) {
	valid := `{"id":"local:test","name":"test","kind":"vm","runtime":"qemu","state":"running"}`
	for _, tc := range []struct{ name, info, doctor, version, reason string }{
		{"version", valid, readinessDoctor, "cua 0.8.0", "cli_version_unverified"},
		{"target", strings.Replace(valid, "local:test", "local:other", 1), readinessDoctor, "cua 0.7.0", "runtime_contract_mismatch"},
		{"runtime", strings.Replace(valid, "qemu", "lume", 1), readinessDoctor, "cua 0.7.0", "runtime_contract_mismatch"},
		{"contradiction", strings.Replace(valid, `"state":"running"`, `"state":"running","status":"stopped"`, 1), readinessDoctor, "cua 0.7.0", "runtime_contract_mismatch"},
		{"malformed", `{`, readinessDoctor, "cua 0.7.0", "runtime_query_failed"},
		{"oversized", strings.Repeat("x", 256<<10+1), readinessDoctor, "cua 0.7.0", "runtime_query_failed"},
		{"driver", valid, strings.Replace(readinessDoctor, "pass", "fail", 1), "cua 0.7.0", "driver_version_unverified"},
		{"missing-driver", valid, `{"checks":[]}`, "cua 0.7.0", "driver_version_unverified"},
		{"duplicate-driver", valid, strings.Replace(readinessDoctor, "]}", `,{"id":"driver.version","status":"pass","message":"linked cua-driver 0.38.0, image pins 0.38.0"}]}`, 1), "cua 0.7.0", "driver_version_unverified"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, _ := readinessFixture(t, tc.info, tc.doctor, tc.version)
			r := CheckReadiness(context.Background(), cfg, Target{"local:test", "Form"})
			if r.RuntimeReady || r.Reason != tc.reason {
				t.Fatal(r)
			}
		})
	}
}

func TestReadinessCancellationAndStoppedAdmission(t *testing.T) {
	cfg, marker := readinessFixture(t, `{"id":"local:test","name":"test","kind":"vm","runtime":"qemu","state":"stopped"}`, "private-token", "cua 0.7.0")
	_, err := Start(context.Background(), cfg, Target{"local:test", "Form"})
	if err == nil || !strings.Contains(err.Error(), "runtime_stopped") {
		t.Fatal(err)
	}
	calls, _ := os.ReadFile(marker)
	if strings.Contains(string(calls), "doctor") || strings.Contains(string(calls), "mcp") {
		t.Fatal("stopped admission launched guest client")
	}
	lock, err := acquireLease(cfg, Target{"local:test", "Form"})
	if err != nil {
		t.Fatal("failed admission leaked lease", err)
	}
	lock.Close()
	if err := os.WriteFile(cfg.Binary, []byte("#!/bin/sh\nexec sleep 60\n"), 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	r := CheckReadiness(ctx, cfg, Target{"local:test", "Form"})
	if r.RuntimeReady || r.Reason != "cli_version_unverified" || time.Since(start) > 2*time.Second {
		t.Fatal(r)
	}
}
