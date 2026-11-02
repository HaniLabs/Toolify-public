package service

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/collector"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/cua"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/storage"
)

// createBrowserAccount intentionally grants no delegated or provider authority.
// The two immutable records become visible in a single durable state replacement.
func (s *Service) createBrowserAccount(principal string, args map[string]any) (any, error) {
	if principal != "owner" {
		return nil, errors.New("owner required")
	}
	for k := range args {
		if k != "id" && k != "origins" && k != "browser_settings" && k != "browser_runtime" {
			return nil, errors.New("unsupported account creation field: " + k)
		}
	}
	var input struct {
		BrowserRuntime string               `json:"browser_runtime"`
		ID             string               `json:"id"`
		Origins        []string             `json:"origins"`
		Settings       *cua.BrowserSettings `json:"browser_settings"`
	}
	rawInput, err := json.Marshal(args)
	if err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(rawInput))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		return nil, err
	}
	if !evidence.ValidID(input.ID) {
		return nil, errors.New("invalid account identifier")
	}
	if len(input.Origins) < 1 || len(input.Origins) > 16 {
		return nil, errors.New("provide 1..16 exact website origins")
	}
	seen := map[string]bool{}
	for _, origin := range input.Origins {
		parsed, err := url.Parse(origin)
		if err != nil || parsed.Hostname() == "" || strings.ContainsAny(origin, "?#") {
			return nil, errors.New("invalid origin")
		}
		if seen[origin] {
			return nil, errors.New("duplicate website origin")
		}
		seen[origin] = true
	}
	env := Environment{BrowserRuntime: input.BrowserRuntime, ID: evidence.ID(), Kind: "browser", Profile: evidence.ID(), Origins: input.Origins, BrowserSettings: input.Settings}
	if err := validateEnvironment(env); err != nil {
		return nil, err
	}
	a := Account{ID: input.ID, EnvironmentID: env.ID, State: "active", Updated: time.Now().UTC(), Revision: 1}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.state.Accounts[a.ID]; exists {
		return nil, errors.New("account already exists; inspect account.get before retrying")
	}
	if _, exists := s.state.Environments[env.ID]; exists {
		return nil, errors.New("environment identifier collision; retry creation")
	}
	for _, existing := range s.state.Environments {
		if existing.Profile == env.Profile {
			return nil, errors.New("profile identifier collision; retry creation")
		}
	}
	staged := s.state
	staged.Accounts = maps.Clone(s.state.Accounts)
	staged.Environments = maps.Clone(s.state.Environments)
	staged.Accounts[a.ID] = a
	staged.Environments[env.ID] = env
	_, err = s.commitStateLocked(staged)
	if err != nil {
		return nil, err
	}
	return map[string]any{"account": a, "environment": env, "authentication": "not verified"}, nil
}

// Caller holds s.mu. A post-rename sync failure still installs the same state
// in memory; callers must report the error and retain any necessary fence.
func (s *Service) commitStateLocked(staged State) (bool, error) {
	raw, err := json.MarshalIndent(staged, "", "  ")
	if err != nil {
		return false, err
	}
	committed, err := storage.WriteCommitted(filepath.Join(s.root, "state.json"), raw)
	if committed {
		s.state = staged
	}
	return committed, err
}

func validateEnvironment(env Environment) error {
	if env.BrowserRuntime != "" && (env.Kind != "browser" || env.BrowserRuntime != "spaces") {
		return errors.New("browser_runtime must be omitted or spaces on a browser environment")
	}
	if env.HostProcesses && ((env.Kind != "browser" && env.Kind != "macos-native") || !collector.ProcessTreeAvailable()) {
		return errors.New("host_processes requires a supported macOS browser or native environment")
	}
	if !evidence.ValidID(env.ID) || (env.Kind != "browser" && !isAndroidKind(env.Kind) && env.Kind != "linux-space" && env.Kind != "macos-native") || env.Profile != "" && !evidence.ValidID(env.Profile) {
		return errors.New("invalid browser environment")
	}
	for _, origin := range env.Origins {
		u, e := url.Parse(origin)
		if e != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
			return errors.New("invalid origin")
		}
	}
	if env.Kind == "browser" && len(env.Origins) == 0 {
		return errors.New("origins required")
	}
	if env.BrowserSettings != nil && env.Kind != "browser" {
		return errors.New("browser_settings requires browser environment")
	}
	if e := env.BrowserSettings.Validate(); e != nil {
		return e
	}
	if e := validateMacEnvironment(env); e != nil {
		return e
	}
	if e := validateSpaceEnvironment(env); e != nil {
		return e
	}
	if e := validateAndroidEnvironment(env); e != nil {
		return e
	}
	if e := validateInteractiveEnvironment(env); e != nil {
		return e
	}
	if e := validateLinkOutcome(env); e != nil {
		return e
	}
	if e := validateJSONOutcomeEnvironment(env); e != nil {
		return e
	}
	if e := validateNativeEnvironment(env); e != nil {
		return e
	}
	if e := validateHTTPRules(env); e != nil {
		return e
	}
	if e := collector.ValidateModules(env.Collectors); e != nil {
		return e
	}
	return nil
}
