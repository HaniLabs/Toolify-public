//go:build darwin

package cua

import (
	"os/exec"
	"syscall"
)

func setTestProcessGroup(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} }
