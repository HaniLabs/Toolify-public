package service

import (
	"context"
	"errors"
	"path/filepath"
	"runtime"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/android"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/cua"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/spaces"
)

// This owner-only entry point deliberately precedes ordinary account admission:
// cleanup uncertainty may have fenced that admission. It instead requires no
// remaining calls/jobs/captures and fences new work throughout verification.
func (s *Service) verifyCaptureCleanup(ctx context.Context, principal, account, run string, deviceReady bool) (any, error) {
	if principal != "owner" {
		return nil, errors.New("owner required")
	}
	s.mu.Lock()
	a, env, err := s.authorizeLocked(principal, account)
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}
	r, ok := s.state.Captures[run]
	if !ok || r.AccountID != account || r.EnvironmentID != env.ID {
		s.mu.Unlock()
		return nil, errors.New("capture unavailable")
	}
	remoteNotDispatched := s.remoteAndroidNotDispatchedLocked(env, run)
	if (env.Kind == "android-usb" || env.Kind == "android-remote" && !remoteNotDispatched) && !deviceReady {
		s.mu.Unlock()
		return nil, errors.New("External Android cleanup requires owner device_ready_assurance=true after inspecting the external device; prior action outcome remains unverified and will not be replayed")
	}
	if err := s.validateRemoteAndroidAuthority(env); err != nil && !remoteNotDispatched {
		s.mu.Unlock()
		return nil, err
	}
	supported := env.Kind == "linux-space" && spaces.CleanupSupported() || env.Kind == "browser" && env.BrowserRuntime == "spaces" && cua.BrowserHostSupported()
	if env.Kind != "linux-space" && runtime.GOOS == "darwin" {
		supported = env.Kind == "android-remote" || env.Kind == "browser" || env.Kind == "macos-native" || (isAndroidKind(env.Kind) && runtime.GOARCH == "arm64" && s.AndroidPython != "" && (env.Kind != "android-emulator" || s.AndroidBridge != "") && (env.Kind != "android-usb" || s.AndroidUSBBridge != ""))
	}
	if !supported {
		s.mu.Unlock()
		return nil, errors.New("cleanup verification requires a supported adapter on this host")
	}
	if !contains([]string{"interrupted", "failed", "completed"}, r.State) || !r.cleanupUnresolved() {
		s.mu.Unlock()
		return nil, errors.New("capture has no unresolved terminal cleanup")
	}
	spacesBrowserOwnership := s.state.SpacesBrowserOwnership[run]
	ownership := s.state.BrowserOwnership[run]
	spaceOwnership := s.state.SpaceOwnership[run]
	remoteOwnership, hasRemoteOwnership := s.state.AndroidRemoteOwnership[run]
	g := s.activityLocked(account)
	active := len(g.calls) > 0 || s.leases[env.ID] != "" || (a.ChangePending && a.ChangeError == "")
	for id := range s.jobDone {
		if s.state.Jobs[id].AccountID == account {
			active = true
		}
	}
	for id := range s.captureDone {
		if s.state.Captures[id].AccountID == account {
			active = true
		}
	}
	if active {
		s.mu.Unlock()
		return nil, errors.New("account work or cleanup is still active")
	}
	lease := "cleanup-" + evidence.ID()
	s.leases[env.ID] = lease
	g.blocked = true
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.leases, env.ID)
		g.blocked = s.state.Accounts[account].ChangePending
		s.mu.Unlock()
	}()
	if env.Kind == "macos-native" {
		return s.verifyMacCleanup(ctx, a, env, r)
	}
	var proof map[string]any
	var method string
	var guard *android.Client
	var remoteGuard *android.RemoteControl
	if env.Kind == "browser" {
		method = cua.BrowserCleanupMethod
		if env.BrowserRuntime == "spaces" {
			method = "local-spaces-browser-quiescence-v1"
			proof, err = cua.VerifySpacesBrowserCleanup(ctx, spacesBrowserOwnership)
		} else {
			proof, err = cua.VerifyBrowserCleanup(ctx, ownership)
		}
		if err != nil {
			return nil, err
		}
	} else if env.Kind == "linux-space" {
		if env.Space == nil {
			return nil, errors.New("Linux Space target unavailable")
		}
		spaceGuard, verifyErr := spaces.VerifyCleanup(ctx, s.Spaces, *env.Space, spaceOwnership)
		if verifyErr != nil {
			return nil, verifyErr
		}
		defer spaceGuard.Close()
		proof = spaceGuard.Proof
		method = spaces.CleanupMethod
	} else if remoteNotDispatched {
		method = "remote-android-no-dispatch-v1"
		proof = map[string]any{"method": method, "prepared_checkpoint": true, "ownership_dispatch_not_enabled": true, "device_commands_issued": false, "scope": "this capture never enabled remote control; no assertion about other device activity"}
	} else if env.Kind == "android-remote" {
		if !hasRemoteOwnership || !remoteOwnershipMatches(env, remoteOwnership) {
			return nil, errors.New("recorded remote ownership required")
		}
		remoteGuard, err = android.VerifyRemoteControlCleanup(ctx, s.AndroidRemoteHost, remoteOwnership)
		if err != nil {
			return nil, err
		}
		defer remoteGuard.Close()
		method = android.RemoteCleanupMethod
		proof = remoteGuard.Binding
		owner, _ := proof["remote_owner"].(map[string]any)
		if owner["package"] != env.AndroidPackage {
			return nil, errors.New("remote cleanup package binding changed")
		}
		proof["device_ready_assurance"] = true
		proof["outcome_basis"] = "owner inspected external device; prior action outcome not independently verified; no replay"
	} else if env.Kind == "android-usb" {
		state := filepath.Join(s.root, "android", env.ID)
		guard, err = android.VerifyAttachedCleanup(ctx, s.AndroidPython, s.AndroidUSBBridge, state, env.AndroidUSBSerial)
		if err != nil {
			return nil, err
		}
		defer guard.Close()
		method = "attached-android-local-control-release-v1"
		proof = guard.Binding
		if proof["method"] != method || proof["state_directory"] != state || proof["serial"] != env.AndroidUSBSerial || proof["device_lease_held"] != true || proof["local_control_released"] != true || proof["device_commands_issued"] != false {
			return nil, errors.New("USB local-control proof incomplete")
		}
		proof["device_ready_assurance"] = true
		proof["outcome_basis"] = "owner inspected external device; prior action outcome not independently verified; no replay"
	} else {
		state := filepath.Join(s.root, "android", env.ID)
		guard, err = android.VerifyCleanup(ctx, s.AndroidPython, s.AndroidBridge, state)
		if err != nil {
			return nil, err
		}
		defer guard.Close()
		method = "local-android-host-quiescence-v1"
		proof = guard.Binding
		if proof["method"] != method || proof["state_directory"] != state || proof["host_lock_held"] != true || proof["runtime_processes_absent"] != true || proof["private_ports_clear"] != true {
			return nil, errors.New("Android cleanup proof incomplete")
		}
	}
	var networkProof map[string]any
	if env.AndroidHTTPCapture != nil || r.HTTPObserver != nil {
		listener, p, e := verifyHTTPObserverCleanup(ctx, env, r.HTTPObserver)
		if e != nil {
			return nil, e
		}
		defer listener.Close()
		networkProof = p
		proof["http_proxy_cleanup"] = networkProof
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	if (guard != nil && !guard.Alive()) || (remoteGuard != nil && !remoteGuard.Alive()) {
		return nil, errors.New("Android cleanup verification lease was lost")
	}
	// Keep the historical error and interruption; append a separate scoped receipt.
	receipt, err := s.Evidence.Append(evidence.Event{RunID: run, AccountID: account, EnvironmentID: env.ID, Kind: "capture.cleanup_verified", Data: map[string]any{"proof": proof, "previous_cleanup_error": r.CleanupError, "task_replayed": false}}, nil)
	if err != nil {
		return nil, err
	}
	// The append above is the durable receipt. Keep the persisted capture fenced
	// until host commit is acknowledged. A crash on either side is retryable with
	// this same ownership; the host accepts a matching already-released marker.
	if remoteGuard != nil {
		if s.remoteAndroidBoundary != nil {
			s.remoteAndroidBoundary(run, "cleanup-receipt")
		}
		if err := remoteGuard.Commit(ctx); err != nil {
			return nil, err
		}
		if s.remoteAndroidBoundary != nil {
			s.remoteAndroidBoundary(run, "cleanup-committed")
		}
	}
	previous := r
	if networkProof != nil {
		copy := *r.HTTPObserver
		copy.Closed = true
		r.HTTPObserver = &copy
	}
	r.CleanupVerification = &CleanupVerification{VerifiedAt: time.Now().UTC(), Method: method, EvidenceRef: run + "/" + receipt.ID}
	s.state.Captures[run] = r
	previousAccount := a
	if a.ChangePending {
		unresolved := false
		for _, other := range s.state.Captures {
			if other.AccountID == account && other.cleanupUnresolved() && !other.Ended.Before(a.Updated) {
				unresolved = true
			}
		}
		if !unresolved {
			if a.SessionCleanup {
				if err = s.Evidence.ForgetHandoffs(account); err != nil {
					s.state.Captures[run] = previous
					return nil, err
				}
				delete(s.state.Sessions, account)
			}
			a.ChangePending = false
			a.SessionCleanup = false
			a.ChangeError = ""
			s.state.Accounts[account] = a
		}
	}
	if err = s.save(); err != nil {
		s.state.Captures[run] = previous
		s.state.Accounts[account] = previousAccount
		return nil, err
	}
	if env.Kind == "android-usb" {
		committed, commitErr := guard.Call(ctx, "android_cleanup_commit", map[string]any{})
		if commitErr != nil || committed["committed"] != true {
			// A crash before this commit leaves the installation-wide marker
			// fenced. A later failed admission can be owner-verified again.
			s.state.Captures[run] = previous
			s.state.Accounts[account] = previousAccount
			return nil, errors.Join(errors.New("USB shared cleanup commit unverified"), commitErr, s.save())
		}
	}
	return r, nil
}
