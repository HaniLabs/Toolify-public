//go:build !darwin && !linux

package spaces

import (
	"context"
	"errors"
	"os/exec"
)

func CleanupSupported() bool               { return false }
func configureClientProcess(cmd *exec.Cmd) {}
func clientOwnership(cmd *exec.Cmd, cfg Config, target Target) (*Ownership, error) {
	return nil, errors.New("Linux Space client ownership requires supported macOS or Linux host")
}
func checkHostCleanup(ctx context.Context, o *Ownership) error {
	return errors.New("Linux Space cleanup verification requires supported macOS or Linux host")
}
