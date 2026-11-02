//go:build !linux

package cua

import (
	"context"
	"errors"
	"os/exec"
	"strconv"
	"strings"
)

func processMetadata(ctx context.Context, pid int) (int, int, error) {
	raw, err := exec.CommandContext(ctx, "/bin/ps", "-p", strconv.Itoa(pid), "-o", "ppid=,pgid=").Output()
	fields := strings.Fields(string(raw))
	if err != nil || len(fields) != 2 {
		return 0, 0, errors.New("owned process metadata unavailable")
	}
	parent, e := strconv.Atoi(fields[0])
	group, g := strconv.Atoi(fields[1])
	if e != nil || g != nil {
		return 0, 0, errors.New("owned process metadata invalid")
	}
	return parent, group, nil
}
func processCommand(ctx context.Context, pid int) ([]byte, error) {
	return exec.CommandContext(ctx, "/bin/ps", "-ww", "-p", strconv.Itoa(pid), "-o", "command=").Output()
}
func configureSpacesProcess(cmd *exec.Cmd)      {}
func validHostIdentity(pid int, id string) bool { return strings.HasPrefix(id, strconv.Itoa(pid)+":") }
func verifyProfileInventory(ctx context.Context, o *BrowserOwnership) error {
	raw, err := exec.CommandContext(ctx, "/bin/ps", "-ww", "-axo", "pid=,pgid=,stat=,command=").Output()
	if err != nil {
		return errors.New("browser process inventory unavailable")
	}
	return checkBrowserInventory(string(raw), o)
}
func verifySpacesControllerGroups(o *SpacesBrowserOwnership) error { return nil }
