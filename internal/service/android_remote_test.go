package service

import (
	"context"
	"encoding/base64"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/android"
)

func remoteEnvironment() Environment {
	return Environment{ID: "remote", Kind: "android-remote", AndroidPackage: "com.android.settings", AndroidSharedDevice: true, AndroidRemote: &AndroidRemoteTarget{HostID: "01234567-89ab-cdef-0123-456789abcdef", HostKeySHA256: "SHA256:" + base64.RawStdEncoding.EncodeToString(make([]byte, 32)), DeviceID: "phone"}}
}
func TestRemoteAndroidImmutableAuthorityAndAccountBoundaries(t *testing.T) {
	s, _ := accountFixture(t)
	ctx := context.Background()
	env := remoteEnvironment()
	put := func(e Environment) error {
		var args map[string]any
		if err := decode(e, &args); err != nil {
			t.Fatal(err)
		}
		_, err := s.Call(ctx, "owner", "environment.put", args)
		return err
	}
	if put(env) == nil {
		t.Fatal("unconfigured authority accepted")
	}
	s.AndroidRemoteHost = &android.RemoteHostConfig{HostID: env.AndroidRemote.HostID, HostKeySHA256: env.AndroidRemote.HostKeySHA256}
	for _, mutate := range []func(*Environment){
		func(e *Environment) { e.AndroidSharedDevice = false }, func(e *Environment) { e.AndroidUSBSerial = "other" }, func(e *Environment) { e.AndroidLogcatStream = true }, func(e *Environment) { e.AndroidPerfettoSeconds = 10 }, func(e *Environment) { e.Kind = "browser"; e.Origins = []string{"http://127.0.0.1:7320"} }, func(e *Environment) { e.AndroidRemote = nil }, func(e *Environment) { e.AndroidRemote.HostID = "other" }, func(e *Environment) { e.AndroidRemote.DeviceID = "phone/other" }, func(e *Environment) { e.AndroidRemote.HostKeySHA256 = "SHA256:other" },
	} {
		bad := remoteEnvironment()
		mutate(&bad)
		if put(bad) == nil {
			t.Fatal("invalid remote environment accepted", bad)
		}
	}
	if err := put(env); err != nil {
		t.Fatal(err)
	}
	alias := remoteEnvironment()
	alias.ID = "alias"
	alias.AndroidPackage = "other.app"
	if put(alias) == nil {
		t.Fatal("same remote mapping alias accepted")
	}
	if _, err := s.Call(ctx, "owner", "account.put", map[string]any{"id": "remote-account", "environment_id": env.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Call(ctx, "owner", "account.put", map[string]any{"id": "other-account", "environment_id": env.ID}); err == nil {
		t.Fatal("second account shares remote storage")
	}
	s.AndroidRemoteHost.HostID = "changed"
	if _, err := s.Call(ctx, "owner", "capture.start", map[string]any{"account_id": "remote-account"}); err == nil {
		t.Fatal("changed host authority admitted")
	}
	if len(s.state.Captures) != 0 {
		t.Fatal("mismatched authority created capture")
	}
}

func TestRemoteAndroidCleanupAuthorityAndProvenance(t *testing.T) {
	s, _ := accountFixture(t)
	env := remoteEnvironment()
	owned := android.RemoteOwnership{HostID: env.AndroidRemote.HostID, HostKeySHA256: env.AndroidRemote.HostKeySHA256, DeviceID: "phone", SessionID: "0123456789abcdef0123456789abcdef"}
	s.state.Environments[env.ID] = env
	s.state.Accounts["phone"] = Account{ID: "phone", EnvironmentID: env.ID, State: "active"}
	s.state.Captures["run"] = CaptureRecord{RunID: "run", AccountID: "phone", EnvironmentID: env.ID, State: "interrupted", CleanupError: "unknown", Ended: time.Now()}
	s.state.AndroidRemoteOwnership = map[string]android.RemoteOwnership{"run": owned}
	s.AndroidRemoteHost = &android.RemoteHostConfig{HostID: owned.HostID, HostKeySHA256: owned.HostKeySHA256}
	ctx := context.Background()
	for _, principal := range []string{"owner", "agent"} {
		args := map[string]any{"account_id": "phone", "run_id": "run"}
		if principal == "agent" {
			args["device_ready_assurance"] = true
		}
		if _, err := s.Call(ctx, principal, "capture.verify_cleanup", args); err == nil {
			t.Fatal("cleanup assurance boundary accepted")
		}
	}
	owner := map[string]any{"host_id": owned.HostID, "device_id": owned.DeviceID, "session_id": owned.SessionID, "package": env.AndroidPackage}
	binding := map[string]any{"remote_owner": owner, "runtime": "remote-usb", "cua_version": "0.9.1", "device_lease_held": true, "device_and_server_owned": false, "package": env.AndroidPackage, "serial": "synthetic-phone", "boot_id": owned.HostID}
	if !s.remoteAndroidBinding(env, "run", binding) {
		t.Fatal("bound provenance rejected")
	}
	owner["session_id"] = "different"
	if s.remoteAndroidBinding(env, "run", binding) {
		t.Fatal("foreign session accepted")
	}
	owner["session_id"] = owned.SessionID
	owner["package"] = "other.app"
	if s.remoteAndroidBinding(env, "run", binding) {
		t.Fatal("remapped package accepted")
	}
	if !s.state.Captures["run"].cleanupUnresolved() {
		t.Fatal("cleanup uncertainty erased")
	}
}

func TestRemotePreparationNoDispatchProof(t *testing.T) {
	s, _ := accountFixture(t)
	env := remoteEnvironment()
	s.state.Environments[env.ID] = env
	s.state.Accounts["phone"] = Account{ID: "phone", EnvironmentID: env.ID, State: "active"}
	s.state.Captures["run"] = CaptureRecord{RunID: "run", AccountID: "phone", EnvironmentID: env.ID, State: "interrupted", CleanupError: "restart", Ended: time.Now()}
	s.state.AndroidRemoteCheckpoints = map[string]RemoteAndroidCheckpoint{"run": {EnvironmentID: env.ID, Phase: "prepared-v1"}}
	// No host configuration or device assurance is needed to prove no dispatch.
	result, err := s.Call(context.Background(), "owner", "capture.verify_cleanup", map[string]any{"account_id": "phone", "run_id": "run"})
	if runtime.GOOS != "darwin" {
		if err == nil || !strings.Contains(err.Error(), "supported adapter") || !s.state.Captures["run"].cleanupUnresolved() {
			t.Fatal("unsupported Android host lost its cleanup fence", err)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	r := result.(CaptureRecord)
	if r.State != "interrupted" || r.CleanupError != "restart" || r.CleanupVerification == nil || r.CleanupVerification.Method != "remote-android-no-dispatch-v1" {
		t.Fatal("lost history or wrong proof", r)
	}
}

func TestRemotePreparationCannotEraseDispatchedOwnership(t *testing.T) {
	for _, phase := range []string{"", "prepared-v1", "dispatch-enabled-v1"} {
		t.Run(phase, func(t *testing.T) {
			s, _ := accountFixture(t)
			env := remoteEnvironment()
			s.state.Environments[env.ID] = env
			s.state.Accounts["phone"] = Account{ID: "phone", EnvironmentID: env.ID, State: "active"}
			s.state.Captures["run"] = CaptureRecord{RunID: "run", AccountID: "phone", EnvironmentID: env.ID, State: "interrupted", CleanupError: "restart", Ended: time.Now()}
			if phase != "" {
				s.state.AndroidRemoteCheckpoints = map[string]RemoteAndroidCheckpoint{"run": {EnvironmentID: env.ID, Phase: phase}}
			}
			if phase == "prepared-v1" {
				s.state.AndroidRemoteOwnership = map[string]android.RemoteOwnership{"run": {SessionID: "recorded"}}
			}
			if _, err := s.Call(context.Background(), "owner", "capture.verify_cleanup", map[string]any{"account_id": "phone", "run_id": "run", "device_ready_assurance": true}); err == nil {
				t.Fatal("ambiguous or dispatched state treated as no dispatch")
			}
			if !s.state.Captures["run"].cleanupUnresolved() {
				t.Fatal("fence erased")
			}
		})
	}
}
