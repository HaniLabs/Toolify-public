package cua

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/gofrs/flock"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/storage"
)

const NativeCleanupMethod = "macos-original-daemon-and-proxy-absence-v1"
const NativeCheckpointCleanupMethod = "macos-recorded-session-quiescence-v2"

type NativeCheckpoint struct {
	Version                int             `json:"version"`
	Ownership              NativeOwnership `json:"ownership"`
	Phase                  string          `json:"phase"`
	UpdatedAt              time.Time       `json:"updated_at"`
	NoToolsDispatched      bool            `json:"no_tools_dispatched"`
	SessionEndAcknowledged bool            `json:"session_end_acknowledged"`
}

func (c NativeCheckpoint) Validate() error {
	validPhase := c.Phase == "prepared" && c.NoToolsDispatched && !c.SessionEndAcknowledged || c.Phase == "dispatch-enabled" && !c.NoToolsDispatched && !c.SessionEndAcknowledged || c.Phase == "closed" && c.NoToolsDispatched != c.SessionEndAcknowledged
	if c.Version != 1 || c.UpdatedAt.IsZero() || !validPhase || !validNativeOwnership(c.Ownership) {
		return errors.New("valid durable native lifecycle checkpoint required")
	}
	return nil
}

type NativeCleanupProof struct {
	Method                 string    `json:"method"`
	VerifiedAt             time.Time `json:"verified_at"`
	OwnershipSHA256        string    `json:"ownership_sha256"`
	OriginalDaemonGone     bool      `json:"original_daemon_gone"`
	ProxyGroupGone         bool      `json:"proxy_group_gone"`
	DesktopLeaseHeld       bool      `json:"desktop_lease_held"`
	ActionReplayed         bool      `json:"action_replayed"`
	OutcomeVerified        bool      `json:"outcome_verified"`
	Basis                  string    `json:"basis,omitempty"`
	NoToolsDispatched      bool      `json:"no_tools_dispatched,omitempty"`
	SessionEndAcknowledged bool      `json:"session_end_acknowledged,omitempty"`
}

func validNativeProcess(p OwnedProcess) bool {
	parts := strings.Split(p.Identity, ":")
	if p.PID <= 1 || len(parts) != 3 || parts[0] != strconv.Itoa(p.PID) {
		return false
	}
	sec, err := strconv.ParseInt(parts[1], 10, 64)
	micro, e := strconv.ParseInt(parts[2], 10, 64)
	return err == nil && e == nil && sec > 0 && micro >= 0 && micro < 1000000
}
func validNativeOwnership(o NativeOwnership) bool {
	return validNativeProcess(o.Client) && validNativeProcess(o.Daemon) && o.Client.PID != o.Daemon.PID && o.ProcessGroup == o.Client.PID && nativeSession.MatchString(o.Session) && filepath.IsAbs(o.Socket) && filepath.Clean(o.Socket) == o.Socket && !strings.ContainsAny(o.Socket, "\x00\r\n")
}

// RecoverNativeCheckpointCleanup accepts only the latest checkpoint from the
// trusted coordinator store, never caller-supplied lifecycle assertions. A
// prepared or closed checkpoint can establish session quiescence with a live
// daemon, but proxy/group absence is always independently rechecked. An active
// checkpoint still requires original-daemon absence. A foreign fence refuses
// recovery regardless of checkpoint phase.
func RecoverNativeCheckpointCleanup(ctx context.Context, checkpoint NativeCheckpoint, prior *NativeCleanupProof, persist func(NativeCleanupProof) error) (NativeCleanupProof, error) {
	cache, err := os.UserCacheDir()
	if err != nil {
		return NativeCleanupProof{}, err
	}
	return recoverNativeCheckpointIn(ctx, checkpoint.Ownership, &checkpoint, prior, persist, filepath.Join(cache, "workflow-program"))
}

// RecoverNativeCleanup is an owner-orchestrated, read-only process check. It
// never stops a daemon, app or proxy. A new transport's session list cannot
// prove quiescence of the old transport, so the original daemon must be gone.
// persist must durably record the scoped proof before the pending file is
// removed. The per-user desktop lease is held through both operations. A
// removal failure can leave a persisted receipt and pending fence; retry with
// the same ownership, rather than treating that receipt as a cleared fence.
func RecoverNativeCleanup(ctx context.Context, o NativeOwnership, persist func(NativeCleanupProof) error) (NativeCleanupProof, error) {
	return ResumeNativeCleanup(ctx, o, nil, persist)
}

// ResumeNativeCleanup permits finalizing an already removed fence only with a
// matching durable receipt. It rechecks process absence and holds the lease;
// an unrelated pending record is never removed, even when a receipt exists.
func ResumeNativeCleanup(ctx context.Context, o NativeOwnership, prior *NativeCleanupProof, persist func(NativeCleanupProof) error) (NativeCleanupProof, error) {
	cache, err := os.UserCacheDir()
	if err != nil {
		return NativeCleanupProof{}, err
	}
	return recoverNativeWithProofIn(ctx, o, prior, persist, filepath.Join(cache, "workflow-program"))
}

func recoverNativeIn(ctx context.Context, o NativeOwnership, persist func(NativeCleanupProof) error, dir string) (NativeCleanupProof, error) {
	return recoverNativeWithProofIn(ctx, o, nil, persist, dir)
}
func recoverNativeWithProofIn(ctx context.Context, o NativeOwnership, prior *NativeCleanupProof, persist func(NativeCleanupProof) error, dir string) (NativeCleanupProof, error) {
	return recoverNativeCheckpointIn(ctx, o, nil, prior, persist, dir)
}
func recoverNativeCheckpointIn(ctx context.Context, o NativeOwnership, checkpoint *NativeCheckpoint, prior *NativeCleanupProof, persist func(NativeCleanupProof) error, dir string) (NativeCleanupProof, error) {
	var proof NativeCleanupProof
	if runtime.GOOS != "darwin" || persist == nil || !validNativeOwnership(o) {
		return proof, errors.New("complete matching macOS daemon and proxy ownership required; legacy fences cannot be cleared")
	}
	if checkpoint != nil && (checkpoint.Validate() != nil || checkpoint.Ownership != o) {
		return proof, errors.New("native lifecycle checkpoint does not match ownership")
	}
	if err := ctx.Err(); err != nil {
		return proof, err
	}
	lease := flock.New(filepath.Join(dir, "native-desktop.lock"))
	defer lease.Close()
	locked, err := lease.TryLock()
	if err != nil || !locked {
		return proof, errors.New("native desktop already leased or unavailable")
	}
	fence := filepath.Join(dir, "native-desktop.pending.json")
	canonical, _ := json.Marshal(o)
	hash := sha256.Sum256(canonical)
	fingerprint := hex.EncodeToString(hash[:])
	st, err := os.Lstat(fence)
	absent := os.IsNotExist(err)
	validPrior := prior != nil && prior.Method == NativeCleanupMethod && prior.OwnershipSHA256 == fingerprint && !prior.VerifiedAt.IsZero() && prior.OriginalDaemonGone && prior.ProxyGroupGone && prior.DesktopLeaseHeld && !prior.ActionReplayed && !prior.OutcomeVerified
	if absent && !validPrior && checkpoint == nil {
		return proof, errors.New("missing native fence requires matching durable cleanup receipt")
	}
	if !absent && (err != nil || !st.Mode().IsRegular() || st.Size() > 16384) {
		return proof, errors.New("regular native cleanup fence required")
	}
	var raw []byte
	if !absent {
		raw, err = os.ReadFile(fence)
		var recorded NativeOwnership
		if err != nil || json.Unmarshal(raw, &recorded) != nil || recorded != o {
			return proof, errors.New("native cleanup fence differs from recorded ownership")
		}
	}
	if err = verifyNativeProxyExit(o); err != nil {
		return proof, err
	}
	id, live, err := processIdentity(o.Daemon.PID)
	if err != nil {
		return proof, err
	}
	daemonGone := !live || id != o.Daemon.Identity
	noTools, ended := false, false
	if checkpoint != nil {
		noTools = checkpoint.NoToolsDispatched
		ended = checkpoint.SessionEndAcknowledged
	}
	if !daemonGone && !noTools && !ended {
		return proof, errors.New("original native daemon still running; session quiescence cannot be established from a new transport")
	}
	if err = ctx.Err(); err != nil {
		return proof, err
	}
	proof = NativeCleanupProof{Method: NativeCleanupMethod, VerifiedAt: time.Now().UTC(), OwnershipSHA256: fingerprint, OriginalDaemonGone: daemonGone, ProxyGroupGone: true, DesktopLeaseHeld: true}
	if checkpoint != nil {
		proof.Method = NativeCheckpointCleanupMethod
		proof.NoToolsDispatched = noTools
		proof.SessionEndAcknowledged = ended
		proof.Basis = "original-daemon-absence"
		if noTools {
			proof.Basis = "durable-checkpoint-before-tool-dispatch"
		}
		if ended {
			proof.Basis = "durable-session-end-acknowledgement"
		}
	}
	if err = persist(proof); err != nil {
		return proof, err
	}
	if err = ctx.Err(); err != nil {
		return proof, err
	}
	if absent {
		return proof, nil
	}
	// No app state or action outcome is inferred from process absence.
	if err = os.Remove(fence); err != nil {
		return proof, err
	}
	d, err := os.Open(dir)
	if err == nil {
		err = d.Sync()
		d.Close()
	}
	if err != nil {
		_, restoreErr := storage.WriteCommitted(fence, raw)
		return proof, errors.Join(err, restoreErr)
	}
	return proof, nil
}
