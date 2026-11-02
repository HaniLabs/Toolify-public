package service

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/cua"
)

func (s *Service) spacesBrowserCapabilities() map[string]any {
	return map[string]any{"configured": s.SpacesBrowser.CLI != "" && s.SpacesBrowser.Runtime != "" && cua.BrowserHostSupported() && (runtime.GOOS == "linux" || s.SpacesBrowser.Home != ""), "environment_field": "browser_runtime=spaces", "runtime": "local macOS/Linux cua-spacesd 0.7.0 / Driver 0.38.0", "scope": "private runtime, isolated profiles, Cua interaction and CDP capture; Mac daemon retained; Linux uses private embedded registration without Keyvault login", "cleanup_operation": "capture.verify_cleanup", "host_supported": cua.BrowserHostSupported(), "input_policy": "Cua default trusted background click is unavailable on Linux; caller may explicitly request dom_event for synthetic ref clicks; saved interactive controls bind input_route in immutable owner policy; no automatic fallback"}
}
func browserDriverVersion(env Environment) string {
	if env.BrowserRuntime == "spaces" {
		return "0.38.0"
	}
	return "0.37.0"
}
func (s *Service) prepareSpacesBrowser(ctx context.Context, run string, env Environment, owned **cua.BrowserOwnership) (*cua.Browser, error) {
	if s.SpacesBrowser.CLI == "" || s.SpacesBrowser.Runtime == "" || (runtime.GOOS != "linux" && s.SpacesBrowser.Home == "") {
		return nil, errors.New("Spaces browser runtime is not configured")
	}
	cfg := s.SpacesBrowser
	cfg.Root = filepath.Join(s.root, "spaces-browser")
	if err := os.MkdirAll(cfg.Root, 0700); err != nil {
		return nil, err
	}
	if s.spacesBrowserBoundary != nil {
		s.spacesBrowserBoundary(run, "not-started")
	}
	return cua.PrepareSpacesTracked(ctx, cfg, "workflow-"+run, env.Profile, env.BrowserSettings, func(cp cua.SpacesBrowserOwnership) error {
		s.mu.Lock()
		// Persist before any next phase may dispatch. A post-rename error still
		// returns failure to the adapter, which tears down only its own children.
		snapshot := cp
		s.state.SpacesBrowserOwnership[run] = &snapshot
		if cp.Browser != nil {
			*owned = cp.Browser
			s.state.BrowserOwnership[run] = cp.Browser
			r := s.state.Captures[run]
			r.ProcessID = cp.Browser.PID
			s.state.Captures[run] = r
		}
		err := s.save()
		s.mu.Unlock()
		if err == nil && s.spacesBrowserBoundary != nil {
			s.spacesBrowserBoundary(run, cp.Phase)
		}
		return err
	})
}
