//go:build linux

package cua

import (
	"context"
	"errors"
	"os/exec"
	"strconv"
	"strings"
	"syscall"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/linuxproc"
)

func processIdentity(pid int) (string, bool, error) { return linuxproc.Identity(pid) }
func processMetadata(ctx context.Context, pid int) (int, int, error) {
	if err := ctx.Err(); err != nil {
		return 0, 0, err
	}
	p, err := linuxproc.Read(pid, true, false)
	if err != nil || !p.Live {
		return 0, 0, errors.New("owned Linux process metadata unavailable")
	}
	return p.Parent, p.Group, nil
}
func processCommand(ctx context.Context, pid int) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p, err := linuxproc.Read(pid, true, true)
	if err != nil || !p.Live || len(p.Command) == 0 {
		return nil, errors.New("owned Linux process command unavailable")
	}
	// Chromium may rewrite /proc cmdline as one flattened argument. Preserve
	// spaces and use the same bounded, unambiguous profile flag parser in both
	// representations. Only the exact Cua-launched PID is read.
	return []byte(strings.ReplaceAll(string(p.Command), "\x00", " ")), nil
}
func configureSpacesProcess(cmd *exec.Cmd)      { cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} }
func validHostIdentity(pid int, id string) bool { return linuxproc.ValidIdentity(pid, id) }
func verifyProfileInventory(ctx context.Context, o *BrowserOwnership) error {
	rows, err := linuxproc.Inventory(ctx, true)
	if err != nil {
		return err
	}
	for _, p := range rows {
		if !p.Live {
			continue
		}
		if p.Group == o.ProcessGroup || strings.Contains(string(p.Command), o.ProfileDirectory) {
			return errors.New("browser or profile process remains present (pid " + strconv.Itoa(p.PID) + ")")
		}
	}
	if o.ProcessGroup > 1 {
		return linuxproc.GroupAbsent(o.ProcessGroup)
	}
	return ctx.Err()
}
func verifySpacesControllerGroups(o *SpacesBrowserOwnership) error {
	for _, p := range []*OwnedProcess{&o.Runtime, o.Client} {
		if p != nil && p.PID > 1 {
			if err := linuxproc.GroupAbsent(p.PID); err != nil {
				return err
			}
		}
	}
	return nil
}
