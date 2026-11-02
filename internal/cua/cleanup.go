package cua

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// BrowserOwnership is private coordinator state, captured from Cua's newly
// launched PID. It is never supplied by a cleanup caller or emitted as evidence.
type OwnedProcess struct {
	PID      int    `json:"pid"`
	Identity string `json:"identity"`
}
type BrowserOwnership struct {
	HostOS           string         `json:"host_os,omitempty"`
	Controllers      []OwnedProcess `json:"controllers"`
	PID              int            `json:"pid"`
	Identity         string         `json:"identity"`
	ProcessGroup     int            `json:"process_group"`
	ProfileDirectory string         `json:"profile_directory"`
}

const BrowserCleanupMethod = "local-browser-quiescence-v1"

func browserOwnership(ctx context.Context, pid int, identity string, driver int) (*BrowserOwnership, error) {
	if !BrowserHostSupported() || !validHostIdentity(pid, identity) {
		return nil, errors.New("browser ownership recovery requires supported host process identity")
	}
	dir, err := ownedProfile(ctx, pid)
	if err != nil {
		return nil, err
	}
	_, group, err := processMetadata(ctx, pid)
	if err != nil || group != pid {
		return nil, errors.New("Cua browser did not have its own process group")
	}
	o := &BrowserOwnership{HostOS: runtime.GOOS, PID: pid, Identity: identity, ProcessGroup: group, ProfileDirectory: dir}
	child := pid
	for i := 0; i < 8; i++ {
		parent, _, err := processMetadata(ctx, child)
		if err != nil || parent <= 1 {
			return nil, errors.New("Cua controller ancestry incomplete")
		}
		id, live, err := processIdentity(parent)
		if err != nil || !live {
			return nil, errors.New("Cua controller identity unavailable")
		}
		o.Controllers = append(o.Controllers, OwnedProcess{PID: parent, Identity: id})
		if parent == driver {
			current, live, err := processIdentity(pid)
			if err != nil || !live || current != identity {
				return nil, errors.New("browser identity changed during ownership observation")
			}
			return o, nil
		}
		child = parent
	}
	return nil, errors.New("Cua controller ancestry exceeded bound")
}
func validOwnership(o *BrowserOwnership) bool {
	return o != nil && len(o.Controllers) > 0 && len(o.Controllers) <= 8 && o.PID > 1 && o.ProcessGroup == o.PID && strings.HasPrefix(o.Identity, strconv.Itoa(o.PID)+":") && filepath.IsAbs(o.ProfileDirectory) && filepath.Clean(o.ProfileDirectory) == o.ProfileDirectory && o.ProfileDirectory != "/" && len(o.ProfileDirectory) > 10 && !strings.ContainsAny(o.ProfileDirectory, "\r\n\x00")
}

// checkBrowserInventory refuses both the original process group and any process
// mentioning the exact recorded profile. Shared services without either marker
// cannot be attributed by this adapter. Zombies cannot perform further writes.
func checkBrowserInventory(raw string, o *BrowserOwnership) error {
	if len(raw) == 0 || len(raw) > 4<<20 {
		return errors.New("browser process inventory unavailable or too large")
	}
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			return errors.New("browser process inventory malformed")
		}
		pid, e := strconv.Atoi(fields[0])
		if e != nil || pid < 1 {
			return errors.New("browser process inventory PID invalid")
		}
		group, e := strconv.Atoi(fields[1])
		if e != nil || group < 0 {
			return errors.New("browser process inventory group invalid")
		}
		if strings.HasPrefix(fields[2], "Z") {
			continue
		}
		if group == o.ProcessGroup || strings.Contains(line, o.ProfileDirectory) {
			return fmt.Errorf("browser or profile process remains present (pid %d)", pid)
		}
	}
	return nil
}
func VerifyBrowserCleanup(ctx context.Context, o *BrowserOwnership) (map[string]any, error) {
	if !BrowserHostSupported() || !validOwnership(o) || !ownershipHostMatches(o.HostOS) || !validHostIdentity(o.PID, o.Identity) {
		return nil, errors.New("recorded matching host browser ownership is required; legacy or incomplete capture cannot be verified automatically")
	}
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	current, live, err := processIdentity(o.PID)
	if err != nil {
		return nil, err
	}
	if live && current == o.Identity {
		return nil, errors.New("recorded browser process is still running")
	}
	for _, controller := range o.Controllers {
		if controller.PID <= 1 || !validHostIdentity(controller.PID, controller.Identity) {
			return nil, errors.New("recorded controller identity invalid")
		}
		current, live, err := processIdentity(controller.PID)
		if err != nil {
			return nil, err
		}
		if live && current == controller.Identity {
			return nil, errors.New("recorded Cua controller is still running")
		}
	}
	if err = verifyProfileInventory(bounded, o); err != nil {
		return nil, err
	}
	// Recheck the original identity after the inventory, never signal its PID.
	current, live, err = processIdentity(o.PID)
	if err != nil {
		return nil, err
	}
	if live && current == o.Identity {
		return nil, errors.New("recorded browser process is still running")
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	hash := sha256.Sum256([]byte(o.ProfileDirectory))
	return map[string]any{"method": BrowserCleanupMethod, "process_id": o.PID, "process_group": o.ProcessGroup, "profile_fingerprint": hex.EncodeToString(hash[:]), "recorded_controllers_absent": true, "original_process_absent": true, "process_group_absent": true, "profile_processes_absent": true, "limitations": []string{"local trusted-host inventory under coordinator admission fence; external launches are not locked", "shared services without profile/group attribution are excluded", "no profile integrity, action outcome or trailing-evidence completeness claim"}}, nil
}

func BrowserHostSupported() bool { return runtime.GOOS == "darwin" || runtime.GOOS == "linux" }
func ownershipHostMatches(host string) bool {
	return host == runtime.GOOS || host == "" && runtime.GOOS == "darwin"
}
