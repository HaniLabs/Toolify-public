package cua

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gofrs/flock"
)

// SpacesBrowserConfig is trusted host configuration, never an action argument.
// On macOS, Home must contain the running Cua daemon. Linux instead creates
// a private embedded registry per capture. Root holds product runtime/profile
// directories. This adapter never starts Keyvault.
type SpacesBrowserConfig struct{ CLI, Runtime, Home, Root string }

// SpacesBrowserOwnership is private recovery state. Checkpoints precede browser
// launch, so an interrupted preparation cannot be mistaken for no dispatch.
// The shared Cua daemon is deliberately absent from the owned process list.
type SpacesBrowserOwnership struct {
	HostOS      string            `json:"host_os,omitempty"`
	Phase       string            `json:"phase"`
	Runtime     OwnedProcess      `json:"runtime"`
	Client      *OwnedProcess     `json:"client,omitempty"`
	Directory   string            `json:"directory"`
	ProfileRoot string            `json:"profile_root"`
	Space       string            `json:"space,omitempty"`
	Browser     *BrowserOwnership `json:"browser,omitempty"`
}

func spacesEnvironment(home, cli, profiles string) []string {
	var env []string
	for _, value := range os.Environ() {
		if !strings.HasPrefix(value, "CUA_") {
			env = append(env, value)
		}
	}
	return append(env, "CUA_HOME="+home, "CUA_TELEMETRY=0", "CUA_SPACES_CLI="+cli, "CUA_DRIVER_BROWSER_PROFILE_ROOT="+profiles)
}

func privateSpacesPath(path string, directory bool) (string, error) {
	if !filepath.IsAbs(path) {
		return "", errors.New("Spaces browser paths must be absolute")
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", errors.New("Spaces browser path unavailable")
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", err
	}
	if directory {
		if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
			return "", errors.New("Spaces browser directories must be private")
		}
	} else if !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		return "", errors.New("Spaces browser executable unavailable")
	}
	return resolved, nil
}
func (cfg SpacesBrowserConfig) canonical() (SpacesBrowserConfig, error) {
	if !BrowserHostSupported() {
		return cfg, errors.New("Spaces browser requires supported macOS or Linux host")
	}
	var err error
	for _, field := range []*string{&cfg.CLI, &cfg.Runtime} {
		if *field, err = privateSpacesPath(*field, false); err != nil {
			return cfg, err
		}
	}
	directories := []*string{&cfg.Root}
	if runtime.GOOS == "darwin" {
		directories = append(directories, &cfg.Home)
	}
	for _, field := range directories {
		if *field, err = privateSpacesPath(*field, true); err != nil {
			return cfg, err
		}
	}
	if cfg.Home == cfg.Root {
		return cfg, errors.New("product runtime root must be separate from the Cua home")
	}
	if runtime.GOOS == "darwin" {
		info, err := os.Lstat(filepath.Join(cfg.Home, "cua.sock"))
		if err != nil || info.Mode()&os.ModeSocket == 0 {
			return cfg, errors.New("existing Cua daemon socket required")
		}
	}
	return cfg, nil
}

// PrepareSpacesTracked owns a private local spacesd and its browser. It is an
// internal adapter until the service persists all checkpoints and exposes its
// recovery fence. The record callback is mandatory and may refuse any phase.
func PrepareSpacesTracked(ctx context.Context, cfg SpacesBrowserConfig, session, profile string, settings *BrowserSettings, record func(SpacesBrowserOwnership) error) (browser *Browser, err error) {
	if record == nil {
		return nil, errors.New("Spaces browser requires durable ownership checkpoints")
	}
	if err = settings.Validate(); err != nil {
		return nil, err
	}
	if session == "" || len(session) > 128 || strings.ContainsAny(session, "\x00\r\n") {
		return nil, errors.New("explicit bounded Spaces session required")
	}
	if profile != "" && !regexpProfile.MatchString(profile) {
		return nil, errors.New("invalid named profile")
	}
	cfg, err = cfg.canonical()
	if err != nil {
		return nil, err
	}
	probeCtx, probeCancel := context.WithTimeout(ctx, 5*time.Second)
	command := exec.CommandContext(probeCtx, cfg.Runtime, "build-info")
	output := &probeOutput{}
	command.Stdout = output
	command.WaitDelay = time.Second
	err = command.Run()
	probeCancel()
	var build struct {
		Version string `json:"version"`
		Driver  string `json:"cua_driver_version"`
	}
	if err != nil || json.Unmarshal(output.buffer.Bytes(), &build) != nil || build.Version != "0.7.0" || build.Driver != "0.38.0" {
		return nil, errors.New("Spaces browser requires runtime 0.7.0 and Driver 0.38.0")
	}
	dir, err := os.MkdirTemp(cfg.Root, "browser-")
	if err != nil {
		return nil, err
	}
	profiles := filepath.Join(dir, "profiles")
	var lease *flock.Flock
	if profile != "" {
		hash := sha256.Sum256([]byte(profile))
		profiles = filepath.Join(cfg.Root, "profiles", hex.EncodeToString(hash[:]))
	}
	if err = os.MkdirAll(profiles, 0700); err != nil {
		return nil, err
	}
	profiles, err = privateSpacesPath(profiles, true)
	if err != nil {
		return nil, err
	}
	lease = flock.New(filepath.Join(profiles, ".workflow.lock"))
	locked, err := lease.TryLock()
	if err != nil || !locked {
		return nil, errors.New("Spaces browser profile is already leased")
	}
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { lease.Unlock() }) }
	success := false
	defer func() {
		if !success {
			release()
		}
	}()
	bytes := make([]byte, 32)
	if _, err = rand.Read(bytes); err != nil {
		return nil, err
	}
	token := hex.EncodeToString(bytes)
	tokenPath := filepath.Join(dir, "token")
	if err = os.WriteFile(tokenPath, []byte(token), 0600); err != nil {
		return nil, err
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	address := listener.Addr().String()
	listener.Close()
	home := cfg.Home
	if runtime.GOOS == "linux" {
		// A private embedded registry per capture avoids shared provider/Keyvault
		// state and concurrent registration mutations on a Linux product host.
		home = filepath.Join(dir, "cua-home")
		if err = os.Mkdir(home, 0700); err != nil {
			return nil, err
		}
	}
	env := spacesEnvironment(home, cfg.CLI, profiles)
	owned := exec.Command(cfg.Runtime, "--listen", address, "--token-file", tokenPath, "--data-dir", filepath.Join(dir, "data"), "--downloads-dir", filepath.Join(dir, "downloads"), "--quic-port", "0", "--cursor-probe", "false")
	configureSpacesProcess(owned)
	owned.Env = env
	owned.WaitDelay = time.Second
	checkpoint := SpacesBrowserOwnership{HostOS: runtime.GOOS, Phase: "prepared", Directory: dir, ProfileRoot: profiles}
	if err = record(checkpoint); err != nil {
		return nil, err
	}
	if err = owned.Start(); err != nil {
		return nil, err
	}
	done := make(chan error, 1)
	go func() { done <- owned.Wait() }()
	var stopOnce sync.Once
	var stopErr error
	stop := func() error {
		stopOnce.Do(func() {
			// The exact child handle is owned by this adapter; no shared daemon is signaled.
			_ = owned.Process.Signal(syscall.SIGTERM)
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				_ = owned.Process.Kill()
				<-done
				stopErr = errors.New("owned Spaces runtime required forced shutdown")
			}
			release()
		})
		return stopErr
	}
	defer func() {
		if !success {
			err = errors.Join(err, stop())
		}
	}()
	id, live, err := processIdentity(owned.Process.Pid)
	if err != nil || !live {
		return nil, errors.New("Spaces runtime identity unavailable")
	}
	checkpoint.Phase = "runtime-started"
	checkpoint.Runtime = OwnedProcess{PID: owned.Process.Pid, Identity: id}
	if err = record(checkpoint); err != nil {
		return nil, err
	}
	ready := false
	for attempt := 0; attempt < 100; attempt++ {
		conn, e := net.DialTimeout("tcp4", address, 100*time.Millisecond)
		if e == nil {
			conn.Close()
			ready = true
			break
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	if !ready {
		return nil, errors.New("private Spaces runtime did not become ready")
	}
	lifetime, releaseClient := browserProcessContext(ctx, browserCancelGrace)
	defer func() {
		if !success {
			releaseClient()
		}
	}()
	arguments := []string{"mcp", "--daemon", filepath.Join(cfg.Home, "cua.sock")}
	if runtime.GOOS == "linux" {
		arguments = []string{"mcp", "--embedded", "--state-dir", filepath.Join(dir, "sandbox-state")}
	}
	cmd := exec.CommandContext(lifetime, cfg.CLI, arguments...)
	configureSpacesProcess(cmd)
	cmd.Env = env
	cmd.WaitDelay = time.Second
	c, err := startCommand(cmd, "0.7.0", func(c *Client) {
		c.ownerPID = owned.Process.Pid
		if runtime.GOOS == "darwin" {
			c.loginProvider.Binary = cfg.CLI
			c.loginProvider.Home = cfg.Home
		}
		c.afterClose = func() error {
			defer releaseClient()
			e := stop()
			_, proofErr := VerifySpacesBrowserCleanup(context.Background(), &checkpoint)
			if e != nil || proofErr != nil {
				return &CleanupError{Err: errors.Join(e, proofErr)}
			}
			return nil
		}
	})
	if err != nil {
		return nil, err
	}
	defer func() {
		if !success {
			err = errors.Join(err, c.Close())
		}
	}()
	id, live, err = processIdentity(cmd.Process.Pid)
	if err != nil || !live {
		return nil, errors.New("Spaces MCP identity unavailable")
	}
	checkpoint.Client = &OwnedProcess{PID: cmd.Process.Pid, Identity: id}
	checkpoint.Phase = "client-started"
	if err = record(checkpoint); err != nil {
		return nil, err
	}
	raw, err := c.RPC("tools/call", map[string]any{"name": "add_space", "arguments": map[string]any{"url": "http://" + address, "token": token, "name": "workflow-" + session}})
	if err != nil {
		return nil, err
	}
	registered, _, err := decodeCallMedia("add_space", raw)
	if err != nil {
		return nil, err
	}
	expected := "direct:" + address
	if registered["id"] != expected || registered["phase"] != "ready" || registered["spacesd_version"] != "0.7.0" {
		return nil, errors.New("private Spaces registration did not match runtime")
	}
	c.space = expected
	c.beforeClose = func() error {
		// Remove the registration while this runtime still occupies its port. A
		// later runtime cannot reuse that address before this removal has settled.
		timer := time.AfterFunc(3*time.Second, func() { _ = cmd.Process.Kill() })
		defer timer.Stop()
		raw, e := c.RPC("tools/call", map[string]any{"name": "remove_space", "arguments": map[string]any{"space": expected}})
		if e != nil {
			return errors.New("private Spaces registration cleanup unverified")
		}
		var response struct {
			IsError bool `json:"isError"`
		}
		if json.Unmarshal(raw, &response) != nil || response.IsError {
			return errors.New("private Spaces registration cleanup refused")
		}
		return nil
	}
	checkpoint.Space = expected
	checkpoint.Phase = "dispatch-enabled"
	if err = record(checkpoint); err != nil {
		return nil, err
	}
	browser, err = prepareBrowser(ctx, c, session, profile, settings, func(b *BrowserOwnership) error {
		if !strings.HasPrefix(b.ProfileDirectory, profiles+string(filepath.Separator)) {
			return errors.New("Cua browser profile escaped configured private root")
		}
		checkpoint.Browser = b
		checkpoint.Phase = "browser-owned"
		return record(checkpoint)
	})
	if err != nil {
		return nil, err
	}
	if browser.Binding["binding_quality"] != "exact" || browser.Binding["endpoint_access_class"] != "driver_owned" {
		closeErr := browser.Close()
		return nil, errors.Join(errors.New("Spaces browser ownership binding unverified"), closeErr)
	}
	browser.Binding["spaces_browser"] = map[string]any{"space": expected, "driver_version": "0.38.0", "runtime_version": "0.7.0"}
	success = true
	return browser, nil
}

// VerifySpacesBrowserCleanup is read-only. Surviving owned controllers or any
// process referencing the scoped profile root keep preparation fenced, even if
// the browser PID was never returned. It never kills or relaunches anything.
func VerifySpacesBrowserCleanup(ctx context.Context, o *SpacesBrowserOwnership) (map[string]any, error) {
	if !BrowserHostSupported() || o == nil || !ownershipHostMatches(o.HostOS) || !validSpacesCheckpoint(*o) {
		return nil, errors.New("recorded Spaces browser ownership required")
	}
	if o.Phase == "not-started" {
		return map[string]any{"method": "local-spaces-browser-quiescence-v1", "phase": o.Phase, "runtime_dispatch_enabled": false, "limits": "durable admission checkpoint; no runtime launch was enabled for this capture"}, nil
	}
	for _, p := range []*OwnedProcess{&o.Runtime, o.Client} {
		if p == nil || p.PID == 0 {
			continue
		}
		if !validHostIdentity(p.PID, p.Identity) {
			return nil, errors.New("recorded Spaces controller identity invalid")
		}
		id, live, err := processIdentity(p.PID)
		if err != nil {
			return nil, err
		}
		if live && id == p.Identity {
			return nil, errors.New("owned Spaces controller is still running")
		}
	}
	if o.Browser != nil {
		if _, err := VerifyBrowserCleanup(ctx, o.Browser); err != nil {
			return nil, err
		}
	}
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := verifyProfileInventory(bounded, &BrowserOwnership{ProcessGroup: -1, ProfileDirectory: o.ProfileRoot}); err != nil {
		return nil, err
	}
	if err := verifyProfileInventory(bounded, &BrowserOwnership{ProcessGroup: -1, ProfileDirectory: o.Directory}); err != nil {
		return nil, err
	}
	if err := verifySpacesControllerGroups(o); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	hash := sha256.Sum256([]byte(o.ProfileRoot))
	return map[string]any{"method": "local-spaces-browser-quiescence-v1", "controllers_absent": true, "profile_processes_absent": true, "profile_fingerprint": hex.EncodeToString(hash[:]), "phase": o.Phase, "limits": "local trusted-host process inventory; no action outcome, profile integrity or registry removal proof"}, nil
}
func validSpacesCheckpoint(o SpacesBrowserOwnership) bool {
	valid := func(p *OwnedProcess) bool {
		return p != nil && p.PID > 1 && strings.HasPrefix(p.Identity, strconv.Itoa(p.PID)+":")
	}
	path := func(p string) bool {
		return filepath.IsAbs(p) && filepath.Clean(p) == p && len(p) > 10 && !strings.ContainsAny(p, "\x00\r\n")
	}
	if o.Phase == "not-started" {
		return o.Runtime == (OwnedProcess{}) && o.Client == nil && o.Directory == "" && o.ProfileRoot == "" && o.Space == "" && o.Browser == nil
	}
	if !path(o.Directory) || !path(o.ProfileRoot) {
		return false
	}
	if o.Phase == "prepared" {
		return o.Runtime == (OwnedProcess{}) && o.Client == nil && o.Space == "" && o.Browser == nil
	}
	if !valid(&o.Runtime) {
		return false
	}
	switch o.Phase {
	case "runtime-started":
		return o.Client == nil && o.Browser == nil && o.Space == ""
	case "client-started":
		return valid(o.Client) && o.Browser == nil && o.Space == ""
	case "dispatch-enabled", "browser-owned":
		host, port, err := net.SplitHostPort(strings.TrimPrefix(o.Space, "direct:"))
		n, e := strconv.Atoi(port)
		if !strings.HasPrefix(o.Space, "direct:") || err != nil || e != nil || host != "127.0.0.1" || n < 1 || n > 65535 || !valid(o.Client) {
			return false
		}
		if o.Runtime.PID == o.Client.PID {
			return false
		}
		if o.Phase == "dispatch-enabled" {
			return o.Browser == nil
		}
		if !validOwnership(o.Browser) || !strings.HasPrefix(o.Browser.ProfileDirectory, o.ProfileRoot+string(filepath.Separator)) {
			return false
		}
		foundRuntime, foundClient := false, false
		for _, controller := range o.Browser.Controllers {
			foundRuntime = foundRuntime || controller == o.Runtime
			foundClient = foundClient || controller == *o.Client
		}
		return foundRuntime && foundClient
	}
	return false
}

var regexpProfile = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
