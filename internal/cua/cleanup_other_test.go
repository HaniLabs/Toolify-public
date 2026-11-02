//go:build !darwin

package cua

import "os/exec"

func setTestProcessGroup(cmd *exec.Cmd) {}
