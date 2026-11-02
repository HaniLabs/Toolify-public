//go:build !darwin

package android

import (
	"errors"
	"os"
	"os/exec"
)

func configureProcess(cmd *exec.Cmd) {}
func forceProcess(cmd *exec.Cmd) {
	if cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}
func (c *Client) interrupt() { forceProcess(c.cmd) }

func OpenAPKSource(path string) (*os.File, error) {
	return nil, errors.New("APK import requires the measured macOS adapter")
}
