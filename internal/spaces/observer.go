package spaces

import (
	"context"
	"errors"
	"os/exec"
)

// ObserverCommand is for trusted embedded collectors. The public API cannot
// choose this program or guest argv. Cua retains guest process/stdio ownership.
func ObserverCommand(cfg Config, target Target, program string) (*exec.Cmd, error) {
	if !CleanupSupported() {
		return nil, errors.New("tracked observers require supported host")
	}
	if err := target.Validate(); err != nil {
		return nil, err
	}
	cfg, err := canonicalConfig(cfg)
	if err != nil {
		return nil, err
	}
	cmd := cfg.command(context.Background(), "sb", "exec", "-i", "--embedded", "--state-dir", cfg.StateDir, target.Name, "--", "python3", "-u", "-c", program)
	configureClientProcess(cmd)
	return cmd, nil
}
func ObserverIdentity(cmd *exec.Cmd, cfg Config, target Target) (*Ownership, error) {
	cfg, err := canonicalConfig(cfg)
	if err != nil {
		return nil, err
	}
	return clientOwnership(cmd, cfg, target)
}
func VerifyObserverExit(ctx context.Context, o *Ownership) error { return checkHostCleanup(ctx, o) }
