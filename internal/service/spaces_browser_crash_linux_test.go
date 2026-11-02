//go:build linux

package service

import (
	"github.com/HaniLabs/Toolify-sanitized-review/internal/cua"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/linuxproc"
)

func testSpacesProcessLive(p cua.OwnedProcess) bool {
	if p.PID < 2 {
		return false
	}
	id, live, err := linuxproc.Identity(p.PID)
	if err != nil {
		panic(err)
	}
	return live && id == p.Identity
}
