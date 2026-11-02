//go:build !darwin

package cua

import "os/exec"

// Native permission probing is unavailable on these platforms.
func configureHostProbe(cmd *exec.Cmd) {}
