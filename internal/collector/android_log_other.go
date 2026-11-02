//go:build !darwin

package collector

import "os/exec"

func configureLogProcess(cmd *exec.Cmd) {}
func killLogProcess(cmd *exec.Cmd) {
	if cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}
