package service

import (
	"context"
	"encoding/base64"
	"errors"
	"regexp"
	"strings"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/android"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

type RemoteAndroidCheckpoint struct {
	EnvironmentID string `json:"environment_id"`
	Phase         string `json:"phase"`
}

func (s *Service) remoteAndroidNotDispatchedLocked(env Environment, run string) bool {
	checkpoint, ok := s.state.AndroidRemoteCheckpoints[run]
	_, owned := s.state.AndroidRemoteOwnership[run]
	return env.Kind == "android-remote" && ok && checkpoint.EnvironmentID == env.ID && checkpoint.Phase == "prepared-v1" && !owned
}

// AndroidRemoteTarget pins an owner's host/device selection. SSH credentials,
// endpoint and user remain startup-only configuration, never agent arguments.
type AndroidRemoteTarget struct {
	HostID        string `json:"host_id"`
	HostKeySHA256 string `json:"host_key_sha256"`
	DeviceID      string `json:"device_id"`
}

var androidRemoteHostID = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)
var androidRemoteDeviceID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

func validateRemoteAndroidTarget(env Environment) error {
	if env.Kind != "android-remote" {
		if env.AndroidRemote != nil {
			return errors.New("android_remote requires android-remote environment")
		}
		return nil
	}
	target := env.AndroidRemote
	if target == nil || !androidRemoteHostID.MatchString(target.HostID) || !androidRemoteDeviceID.MatchString(target.DeviceID) {
		return errors.New("remote Android requires exact host UUID, host key pin and device mapping ID")
	}
	pin, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(target.HostKeySHA256, "SHA256:"))
	if err != nil || len(pin) != 32 || target.HostKeySHA256 != "SHA256:"+base64.RawStdEncoding.EncodeToString(pin) {
		return errors.New("remote Android requires canonical SHA256 host key pin")
	}
	if !env.AndroidSharedDevice || env.AndroidUSBSerial != "" {
		return errors.New("remote Android requires shared-device assurance and host mapping, not a local USB serial")
	}
	if env.AndroidLogcatStream || env.AndroidPerfettoSeconds != 0 {
		return errors.New("remote Android streaming and Perfetto are not integrated")
	}
	return nil
}

func (s *Service) validateRemoteAndroidAuthority(env Environment) error {
	if err := validateRemoteAndroidTarget(env); err != nil {
		return err
	}
	if env.Kind != "android-remote" {
		return nil
	}
	cfg := s.AndroidRemoteHost
	if cfg == nil || cfg.HostID != env.AndroidRemote.HostID || cfg.HostKeySHA256 != env.AndroidRemote.HostKeySHA256 {
		return errors.New("configured SSH authority must match the immutable remote Android target")
	}
	return nil
}

func remoteOwnershipMatches(env Environment, owned android.RemoteOwnership) bool {
	return env.AndroidRemote != nil && owned.HostID == env.AndroidRemote.HostID && owned.HostKeySHA256 == env.AndroidRemote.HostKeySHA256 && owned.DeviceID == env.AndroidRemote.DeviceID && len(owned.SessionID) == 32
}

func (s *Service) remoteAndroidBinding(env Environment, run string, binding map[string]any) bool {
	if env.Kind != "android-remote" {
		return true
	}
	s.mu.Lock()
	owned, ok := s.state.AndroidRemoteOwnership[run]
	s.mu.Unlock()
	owner, _ := binding["remote_owner"].(map[string]any)
	return ok && remoteOwnershipMatches(env, owned) && owner["host_id"] == owned.HostID && owner["device_id"] == owned.DeviceID && owner["session_id"] == owned.SessionID && owner["package"] == env.AndroidPackage && binding["package"] == env.AndroidPackage && binding["runtime"] == "remote-usb" && binding["cua_version"] == "0.9.1" && binding["device_lease_held"] == true && binding["device_and_server_owned"] == false && stringArg(binding, "serial") != "" && androidRemoteHostID.MatchString(stringArg(binding, "boot_id"))
}

func (s *Service) startRemoteAndroid(ctx context.Context, env Environment, run string) (*android.Client, error) {
	remote, err := android.StartRemoteControl(ctx, s.AndroidRemoteHost, env.AndroidRemote.DeviceID, evidence.ID(), func(owned android.RemoteOwnership) error {
		s.mu.Lock()
		saved := false
		defer func() {
			s.mu.Unlock()
			if saved && s.remoteAndroidBoundary != nil {
				s.remoteAndroidBoundary(run, "dispatch-enabled")
			}
		}()
		r, ok := s.state.Captures[run]
		if !ok || r.EnvironmentID != env.ID || r.State != "starting" || !remoteOwnershipMatches(env, owned) {
			return errors.New("remote capture ownership changed before dispatch")
		}
		if s.state.AndroidRemoteOwnership == nil {
			s.state.AndroidRemoteOwnership = make(map[string]android.RemoteOwnership)
		}
		if _, exists := s.state.AndroidRemoteOwnership[run]; exists {
			return errors.New("remote capture ownership already recorded")
		}
		checkpoint := s.state.AndroidRemoteCheckpoints[run]
		if checkpoint.EnvironmentID != env.ID || checkpoint.Phase != "prepared-v1" {
			return errors.New("remote preparation checkpoint required")
		}
		s.state.AndroidRemoteCheckpoints[run] = RemoteAndroidCheckpoint{EnvironmentID: env.ID, Phase: "dispatch-enabled-v1"}
		s.state.AndroidRemoteOwnership[run] = owned
		if err := s.save(); err != nil {
			delete(s.state.AndroidRemoteOwnership, run)
			return err
		}
		saved = true
		return nil
	})
	if err != nil {
		return nil, err
	}
	client := android.RemoteClient(remote)
	if !s.remoteAndroidBinding(env, run, client.Binding) {
		// No app operation is sent through a mismatching host mapping. Return the
		// live client too, so the caller verifies release or records uncertainty.
		return client, errors.New("remote Android package or ownership binding does not match environment")
	}
	return client, nil
}
