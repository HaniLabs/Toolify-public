package keyvault

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func fixture(t *testing.T, body string) Config {
	t.Helper()
	if runtime.GOOS != "darwin" {
		t.Skip("measured macOS provider adapter")
	}
	home := t.TempDir()
	if err := os.Chmod(home, 0700); err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(home, "cua")
	if err := os.WriteFile(binary, []byte("#!/bin/sh\n"+body), 0700); err != nil {
		t.Fatal(err)
	}
	return Config{Binary: binary, Home: home}
}

func TestStatusStrictContractAndPrivateProjection(t *testing.T) {
	base := map[string]any{"version": "0.7.0", "initialized": true, "unlocked": true, "disabled": false, "server_verified": true, "caller_first_party": true, "caller_display": "private caller identity", "items": 123, "unknown_secret": "private test marker"}
	for _, tc := range []struct {
		name, key      string
		value          any
		status, reason string
		ready          bool
	}{
		{"ready", "", nil, "observed", "", true},
		{"locked", "unlocked", false, "observed", "vault_locked", false},
		{"disabled", "disabled", true, "observed", "vault_disabled", false},
		{"server", "server_verified", false, "unavailable", "server_unverified", false},
		{"caller", "caller_first_party", false, "unavailable", "caller_unverified", false},
		{"version", "version", "0.8.0", "unavailable", "status_contract_unverified", false},
		{"missing", "unlocked", nil, "unavailable", "status_contract_unverified", false},
		{"contradiction", "initialized", false, "unavailable", "status_contract_unverified", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			value := map[string]any{}
			for k, v := range base {
				value[k] = v
			}
			if tc.key != "" {
				value[tc.key] = tc.value
			}
			raw, _ := json.Marshal(value)
			cfg := fixture(t, "cat \"$CUA_HOME/status.json\"\n")
			if err := os.WriteFile(filepath.Join(cfg.Home, "status.json"), raw, 0600); err != nil {
				t.Fatal(err)
			}
			r := Check(context.Background(), cfg)
			if r.Status != tc.status || r.Reason != tc.reason || r.RequestsReady != tc.ready || r.LoginIntegrated {
				t.Fatal(r)
			}
			public, _ := json.Marshal(r)
			if strings.Contains(string(public), "private test marker") || strings.Contains(string(public), "private caller identity") || strings.Contains(string(public), "items") {
				t.Fatal("private metadata exposed")
			}
		})
	}
}

func TestStatusOnlyUsesConfiguredReadOnlyCommand(t *testing.T) {
	t.Setenv("CUA_DAEMON", "untrusted-daemon")
	t.Setenv("CUA_SPACES_CLI", "untrusted-helper")
	t.Setenv("CUA_ENV_TOKEN", "private test marker")
	cfg := fixture(t, `test "$#" = 3 && test "$1" = --json && test "$2" = keyvault && test "$3" = status || exit 1
test -z "${CUA_DAEMON+x}" && test -z "${CUA_ENV_TOKEN+x}" || exit 1
test "$CUA_SPACES_CLI" = "$0" && test "$CUA_TELEMETRY" = 0 || exit 1
printf '%s' '{"version":"0.7.0","initialized":false,"unlocked":false,"disabled":false,"server_verified":true,"caller_first_party":true}'
`)
	r := Check(context.Background(), cfg)
	if r.Status != "observed" || r.Reason != "vault_uninitialized" || r.RequestsReady {
		t.Fatal(r)
	}
}

func TestStatusFailureNeverLooksLockedOrReady(t *testing.T) {
	for _, body := range []string{"echo 'private test marker' >&2; exit 1\n", "echo '{}'\n", "printf '%s' '[]'\n", "printf '%s' '{}{}'\n", "/usr/bin/yes x | /usr/bin/head -c 17000\n"} {
		cfg := fixture(t, body)
		r := Check(context.Background(), cfg)
		if r.Status != "unavailable" || r.Initialized != nil || r.Unlocked != nil || r.RequestsReady {
			t.Fatal(r)
		}
	}
	cfg := fixture(t, "exec /bin/sleep 30\n")
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	r := Check(ctx, cfg)
	if r.Status != "unavailable" || r.Reason != "status_query_failed" || time.Since(start) > 2*time.Second {
		t.Fatal(r)
	}
}

func TestStatusConfigurationDoesNotCreateHome(t *testing.T) {
	if r := Check(context.Background(), Config{}); r.Status != "unconfigured" || r.RequestsReady {
		t.Fatal(r)
	}
	cfg := fixture(t, "exit 99\n")
	cfg.Home = filepath.Join(cfg.Home, "missing")
	if r := Check(context.Background(), cfg); r.Reason != "invalid_configuration" {
		t.Fatal(r)
	}
	if _, err := os.Stat(cfg.Home); !os.IsNotExist(err) {
		t.Fatal("status created provider home")
	}
	cfg.Home = filepath.Dir(cfg.Home)
	if err := os.Chmod(cfg.Home, 0755); err != nil {
		t.Fatal(err)
	}
	if r := Check(context.Background(), cfg); r.Reason != "private_home_required" {
		t.Fatal(r)
	}
}
