package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/gofrs/flock"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/admission"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/android"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/broker"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/collector"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/cua"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/interactive"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/jsonvalue"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/keyvault"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/spaces"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/storage"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

type Environment struct {
	JSONOutcome            *JSONOutcomePolicy     `json:"json_outcome,omitempty"`
	LinkOutcome            *LinkOutcomePolicy     `json:"link_outcome,omitempty"`
	BrowserRuntime         string                 `json:"browser_runtime,omitempty"`
	AndroidRemote          *AndroidRemoteTarget   `json:"android_remote,omitempty"`
	AndroidHTTPCapture     *AndroidHTTPCapture    `json:"android_http_capture,omitempty"`
	AndroidHTTPProxy       *android.HTTPProxy     `json:"android_http_proxy,omitempty"`
	AndroidAPKSHA256       string                 `json:"android_apk_sha256,omitempty"`
	AndroidWorkflowPolicy  *AndroidWorkflowPolicy `json:"android_policy,omitempty"`
	AppleEventPolicy       *AppleEventPolicy      `json:"appleevent_policy,omitempty"`
	MacLogs                bool                   `json:"macos_logs,omitempty"`
	MacWorkflowPolicy      *MacWorkflowPolicy     `json:"macos_policy,omitempty"`
	MacOS                  *cua.NativeTarget      `json:"macos,omitempty"`
	DBusPolicy             *DBusPolicy            `json:"dbus_policy,omitempty"`
	LinuxDBus              bool                   `json:"linux_dbus,omitempty"`
	DesktopPolicy          *DesktopPolicy         `json:"desktop_policy,omitempty"`
	Space                  *spaces.Target         `json:"space,omitempty"`
	HostProcesses          bool                   `json:"host_processes,omitempty"`
	HTTPProxy              *broker.Proxy          `json:"http_proxy,omitempty"`
	InteractivePolicy      *interactive.Policy    `json:"interactive_policy,omitempty"`
	BrowserSettings        *cua.BrowserSettings   `json:"browser_settings,omitempty"`
	AndroidPerfettoSeconds int                    `json:"android_perfetto_seconds,omitempty"`
	AndroidLogcatHelpers   []string               `json:"android_logcat_helpers,omitempty"`
	AndroidLogcatStream    bool                   `json:"android_logcat_stream,omitempty"`
	NativeOperations       []string               `json:"native_operations,omitempty"`
	AndroidUSBSerial       string                 `json:"android_usb_serial,omitempty"`
	AndroidSharedDevice    bool                   `json:"android_shared_device_assurance,omitempty"`
	AndroidPackage         string                 `json:"android_package,omitempty"`
	HTTPRules              []broker.Rule          `json:"http_rules,omitempty"`
	Collectors             []string               `json:"collectors,omitempty"`
	CaptureScreenshots     bool                   `json:"capture_screenshots"`
	ID                     string                 `json:"id"`
	Kind                   string                 `json:"kind"`
	Profile                string                 `json:"profile"`
	Origins                []string               `json:"origins"`
}
type Account struct {
	BearerIdentityClaim   []string             `json:"bearer_identity_claim,omitempty"`
	CookiePolicy          *BrowserCookiePolicy `json:"cookie_policy,omitempty"`
	CredentialMode        string               `json:"credential_mode,omitempty"`
	InteractiveOperations map[string][]string  `json:"interactive_operations,omitempty"`
	NativeOperations      map[string][]string  `json:"native_operations,omitempty"`
	HTTPOperations        map[string][]string  `json:"http_operations,omitempty"`
	State                 string               `json:"state"`
	Updated               time.Time            `json:"updated"`
	Revision              uint64               `json:"revision"`
	ChangePending         bool                 `json:"change_pending"`
	SessionCleanup        bool                 `json:"session_cleanup_pending"`
	ChangeError           string               `json:"change_error,omitempty"`
	Grants                map[string][]string  `json:"grants,omitempty"`
	SignInURL             string               `json:"sign_in_url"`
	IdentityURL           string               `json:"identity_url"`
	ID                    string               `json:"id"`
	EnvironmentID         string               `json:"environment_id"`
	ExpectedIdentity      string               `json:"expected_identity"`
	Principals            []string             `json:"principals"`
}
type Job struct {
	Admission           *ExecutionAdmission  `json:"admission,omitempty"`
	InteractiveRecovery bool                 `json:"interactive_recovery,omitempty"`
	Plan                *ApprovalPlan        `json:"approval_plan,omitempty"`
	ApprovedAt          time.Time            `json:"approved_at,omitempty"`
	Transaction         *Transaction         `json:"transaction,omitempty"`
	Validation          *workflow.Validation `json:"validation,omitempty"`
	Principal           string               `json:"principal"`
	RecoveryAttempts    int                  `json:"recovery_attempts"`
	CaptureRunID        string               `json:"capture_run_id,omitempty"`
	ID                  string               `json:"id"`
	AccountID           string               `json:"account_id"`
	VersionID           string               `json:"version_id"`
	State               string               `json:"state"`
	Input               json.RawMessage      `json:"input"`
	Result              *workflow.Result     `json:"result,omitempty"`
	Error               string               `json:"error,omitempty"`
	Created             time.Time            `json:"created"`
	Updated             time.Time            `json:"updated"`
}
type State struct {
	SiteLogins               map[string]SiteLoginRecord             `json:"site_logins,omitempty"`
	SpacesBrowserOwnership   map[string]*cua.SpacesBrowserOwnership `json:"spaces_browser_ownership,omitempty"`
	AndroidRemoteCheckpoints map[string]RemoteAndroidCheckpoint     `json:"android_remote_checkpoints,omitempty"`
	AndroidRemoteOwnership   map[string]android.RemoteOwnership     `json:"android_remote_ownership,omitempty"`
	MacCheckpoints           map[string]cua.NativeCheckpoint        `json:"macos_checkpoints,omitempty"`
	MacOwnership             map[string]*cua.NativeOwnership        `json:"macos_ownership,omitempty"`
	MacCleanupReceipts       map[string]MacCleanupReceipt           `json:"macos_cleanup_receipts,omitempty"`
	SpaceOwnership           map[string]*spaces.Ownership           `json:"space_ownership,omitempty"`
	WorkflowReleases         map[string]WorkflowRelease             `json:"workflow_releases,omitempty"`
	PrincipalTokens          map[string]PrincipalToken              `json:"principal_tokens,omitempty"`
	BrowserOwnership         map[string]*cua.BrowserOwnership       `json:"browser_ownership,omitempty"`
	Tasks                    map[string]Task                        `json:"tasks"`
	Retention                map[string]RetentionPolicy             `json:"retention"`
	Captures                 map[string]CaptureRecord               `json:"captures"`
	Sessions                 map[string]SessionRef                  `json:"sessions"`
	Schedules                map[string]Schedule                    `json:"schedules"`
	Environments             map[string]Environment                 `json:"environments"`
	Accounts                 map[string]Account                     `json:"accounts"`
	Jobs                     map[string]Job                         `json:"jobs"`
}
type Capture struct {
	SiteLogin         siteLoginSession // capture mutex; private provider attempt
	HTTPCollector     *collector.HTTPProxy
	AppleCalls        int
	AppleFailed       bool
	MacOS             *cua.Native
	DBusRPCError      error
	DBusRPC           *spaces.DBusClient
	DBusCollector     *collector.LinuxDBus
	Desktop           *spaces.Client
	ProcessCollector  *collector.ProcessTree
	MacLogCollector   *collector.MacLog
	NativeCollector   *collector.AndroidLog
	PerfettoCollector *collector.AndroidPerfetto
	RecoveryJobID     string // capture mutex; owner-only control while interactive recovery is paused
	WorkflowOwner     string // guarded by capture mutex; rejects concurrent interactive actions
	OperatorActions   int
	Android           *android.Client
	Coverage          evidence.Coverage
	LastSnapshot      string // guarded by capture mutex; Cua refs are snapshot-scoped
	StopReason        string // guarded by service mutex
	TaskID            string
	ActionLimit       int
	ctx               context.Context
	mu                sync.Mutex
	Browser           *cua.Browser
	Observer          *collector.CDP
	Scope             collector.Scope
	cancel            context.CancelFunc
	Actions           int
}
type Service struct {
	auditMu        sync.Mutex
	auditHealth    AuditHealth
	auditIdentity  os.FileInfo
	auditCursorKey []byte

	siteLoginFactory      func(*cua.Browser, Account, func(keyvault.LoginAttempt) error) (siteLoginSession, error) // private protocol test seam
	siteLoginBoundary     func(run, phase string)                                                                  // private crash-test seam
	spacesBrowserBoundary func(run, phase string)                                                                  // Private crash-test seam; no flag/API.
	remoteAndroidBoundary func(run, phase string)                                                                  // Private crash-test seam; no flag/API.
	HTTPNetworkPython     string
	HTTPNetworkHelper     string
	httpCaptureBoundary   func(run, phase string) // Private process-crash test seam; no API/flag.
	ownerMu               sync.RWMutex
	ownerDigest           string
	ownerTokenWrite       func(string, []byte) (bool, error) // private persistence fault injection; no API or flag

	// Private real-process fault injection only; no API or flag selects these.
	appleWorkerBoundary func(run, phase string)
	appleWorkerBinary   string

	// Unexported deterministic fault-injection seam for process-crash tests.
	// Production leaves it nil; it cannot be selected through API or flags.
	nativeCheckpointBoundary func(run, phase string)
	workflowLifecycle        sync.Mutex // serialize public build/validation with release selection
	ctx                      context.Context
	cancel                   context.CancelFunc
	lock                     *flock.Flock
	calls                    sync.WaitGroup
	workers                  sync.WaitGroup
	closing                  bool
	closeOnce                sync.Once
	closeErr                 error
	mu                       sync.Mutex
	provenance               sync.RWMutex // serialize pruning with new saved evidence references
	root                     string
	state                    State
	Evidence                 *evidence.Store
	Workflows                *workflow.Manager
	NativeSocket             string
	SpacesBrowser            cua.SpacesBrowserConfig
	Spaces                   spaces.Config
	Keyvault                 keyvault.Config
	AndroidPython            string
	AndroidBridge            string
	AndroidUSBBridge         string
	AndroidRemoteHost        *android.RemoteHostConfig
	AndroidADBAddress        string
	CuaBinary                string
	captures                 map[string]*Capture
	leases                   map[string]string
	cancels                  map[string]context.CancelFunc
	activities               map[string]*accountActivity
	jobDone                  map[string]chan struct{}
	execution                *admission.Pool
	captureDone              map[string]chan struct{}
	recoveryMu               sync.Mutex
	androidAppsMu            sync.Mutex
}

func New(root, goBinary, cuaBinary string) (*Service, error) {
	abs, e := filepath.Abs(root)
	if e != nil {
		return nil, e
	}
	if e = os.MkdirAll(abs, 0700); e != nil {
		return nil, e
	}
	lock := flock.New(filepath.Join(abs, "service.lock"), flock.SetPermissions(0600))
	locked, e := lock.TryLock()
	if e != nil {
		return nil, e
	}
	if !locked {
		return nil, errors.New("state directory is already owned by another service")
	}
	ready := false
	defer func() {
		if !ready {
			lock.Close()
		}
	}()
	// Refuse malformed stored string encodings before evidence initialization,
	// recovery, or the startup save can normalize and overwrite the original.
	state := State{Environments: map[string]Environment{}, Accounts: map[string]Account{}, Jobs: map[string]Job{}}
	b, e := os.ReadFile(filepath.Join(abs, "state.json"))
	if e == nil {
		if e = jsonvalue.ValidateStringEncoding(b); e != nil {
			return nil, fmt.Errorf("state.json contains invalid JSON string encoding: %w", e)
		}
		if e = json.Unmarshal(b, &state); e != nil {
			return nil, e
		}
	} else if !os.IsNotExist(e) {
		return nil, e
	}
	ev, e := evidence.New(filepath.Join(abs, "evidence"))
	if e != nil {
		return nil, e
	}
	serviceContext, serviceCancel := context.WithCancel(context.Background())
	s := &Service{ctx: serviceContext, cancel: serviceCancel, lock: lock, root: abs, Evidence: ev, Workflows: &workflow.Manager{Root: filepath.Join(abs, "workflows"), Go: goBinary}, CuaBinary: cuaBinary, captures: map[string]*Capture{}, leases: map[string]string{}, cancels: map[string]context.CancelFunc{}, state: state}
	s.execution, _ = admission.New(admission.DefaultLimits())
	s.activities = map[string]*accountActivity{}
	s.jobDone = map[string]chan struct{}{}
	s.captureDone = map[string]chan struct{}{}
	if err := s.validateTokens(); err != nil {
		serviceCancel()
		return nil, err
	}
	if s.state.MacCheckpoints == nil {
		s.state.MacCheckpoints = map[string]cua.NativeCheckpoint{}
	}
	if s.state.MacOwnership == nil {
		s.state.MacOwnership = map[string]*cua.NativeOwnership{}
	}
	if s.state.MacCleanupReceipts == nil {
		s.state.MacCleanupReceipts = map[string]MacCleanupReceipt{}
	}
	if s.state.SpaceOwnership == nil {
		s.state.SpaceOwnership = map[string]*spaces.Ownership{}
	}
	if s.state.SpacesBrowserOwnership == nil {
		s.state.SpacesBrowserOwnership = map[string]*cua.SpacesBrowserOwnership{}
	}
	if s.state.SiteLogins == nil {
		s.state.SiteLogins = map[string]SiteLoginRecord{}
	}
	for run, login := range s.state.SiteLogins {
		login.Attempt = keyvault.InterruptLogin(login.Attempt)
		s.state.SiteLogins[run] = login
	}
	if s.state.BrowserOwnership == nil {
		s.state.BrowserOwnership = map[string]*cua.BrowserOwnership{}
	}
	if s.state.Tasks == nil {
		s.state.Tasks = map[string]Task{}
	}
	for id, t := range s.state.Tasks {
		if t.State == "starting" || t.State == "running" || t.State == "paused" || t.State == "needs-sign-in" || t.State == "verifying" || t.State == "completing" {
			t.State = "interrupted"
			t.Reason = "service restarted; original Cua session unavailable"
			t.Updated = time.Now().UTC()
			s.state.Tasks[id] = t
		}
	}
	if s.state.Retention == nil {
		s.state.Retention = map[string]RetentionPolicy{}
	}
	if s.state.Captures == nil {
		s.state.Captures = map[string]CaptureRecord{}
	}
	if s.state.Sessions == nil {
		s.state.Sessions = map[string]SessionRef{}
	}
	if s.state.Schedules == nil {
		s.state.Schedules = map[string]Schedule{}
	}
	for id, j := range s.state.Jobs {
		if j.InteractiveRecovery && j.State == "needs-sign-in" {
			j.State = "failed"
			j.Error = "service restarted; original interactive recovery session unavailable"
			j.InteractiveRecovery = false
			s.state.Jobs[id] = j
		}
		if j.State == "needs-reconciliation" && j.Transaction != nil && j.Transaction.State == "verified" && j.Transaction.Receipt != nil {
			j.State = "reconciled"
			j.Error = "saved independent receipt confirms submission; workflow output was not recovered"
			j.Updated = time.Now().UTC()
			s.state.Jobs[id] = j
		}
		if j.State == "running" || j.State == "queued" {
			j.State = "failed"
			j.Error = "service restarted; execution outcome must be reconciled before retry"
			if uncertain(j) {
				j.State = "needs-reconciliation"
			}
			j.Updated = time.Now().UTC()
			s.state.Jobs[id] = j
		}
	}
	if e = s.recoverAccountChanges(); e != nil {
		serviceCancel()
		return nil, e
	}
	if e = s.recoverCaptures(); e != nil {
		serviceCancel()
		return nil, e
	}
	if e = s.save(); e != nil {
		serviceCancel()
		return nil, e
	}
	ready = true
	return s, nil
}
func (s *Service) save() error {
	return storage.WriteJSON(filepath.Join(s.root, "state.json"), s.state)
}

func (s *Service) authorize(principal, account string) (Account, Environment, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.authorizeLocked(principal, account)
}
func (s *Service) authorizeLocked(principal, account string) (Account, Environment, error) {
	a, ok := s.state.Accounts[account]
	if !ok {
		return a, Environment{}, errors.New("account unavailable")
	}
	if a.State == "disconnected" && principal != "owner" {
		return a, Environment{}, errors.New("account is disconnected")
	}
	allowed := principal == "owner"
	for _, p := range a.Principals {
		allowed = allowed || p == principal
	}
	if !allowed {
		return a, Environment{}, errors.New("account access denied")
	}
	env, ok := s.state.Environments[a.EnvironmentID]
	if !ok {
		return a, env, errors.New("environment unavailable")
	}
	return a, env, nil
}
func decode(v any, out any) error {
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	return json.Unmarshal(b, out)
}
func stringArg(a map[string]any, k string) string { s, _ := a[k].(string); return s }
func (s *Service) Call(ctx context.Context, principal, op string, args map[string]any) (result any, err error) {
	if e := s.begin(); e != nil {
		return nil, e
	}
	defer s.calls.Done()
	ctx, done := s.callContext(ctx)
	defer done()
	if op == "workflow.create" || op == "workflow.validate" || op == "account.credential.import" {
		s.provenance.RLock()
		defer s.provenance.RUnlock()
	}
	account := stringArg(args, "account_id")
	defer func() { s.auditCall(principal, op, account, args, err) }()
	if op == "audit.query" || op == "audit.status" {
		return s.auditQuery(principal, op, args)
	}
	if op == "keyvault.check" {
		if principal != "owner" {
			return nil, errors.New("owner required")
		}
		if len(args) != 0 {
			return nil, errors.New("keyvault.check takes no arguments")
		}
		return keyvault.Check(ctx, s.Keyvault), nil
	}
	if op == "space.check" {
		return s.checkSpace(ctx, principal, args)
	}
	if op == "android.remote_host.check" {
		if principal != "owner" {
			return nil, errors.New("owner required")
		}
		if len(args) != 0 {
			return nil, errors.New("android.remote_host.check takes no arguments")
		}
		return android.CheckRemoteHost(ctx, s.AndroidRemoteHost), nil
	}
	if op == "android.host.check" {
		if principal != "owner" {
			return nil, errors.New("owner required")
		}
		if len(args) != 0 {
			return nil, errors.New("android.host.check takes no arguments")
		}
		return android.CheckHost(ctx, s.AndroidADBAddress), nil
	}
	if op == "host.check" {
		if principal != "owner" {
			return nil, errors.New("owner required")
		}
		if len(args) != 0 {
			return nil, errors.New("host.check takes no arguments")
		}
		report := cua.CheckHost(ctx, s.CuaBinary)
		report.NativeDesktopAdapter = runtime.GOOS == "darwin" && filepath.IsAbs(s.NativeSocket)
		return report, nil
	}
	if op == "owner.token.status" || op == "owner.token.rotate" {
		return s.ownerToken(principal, op, args)
	}
	if op == "storage.key.status" {
		if principal != "owner" {
			return nil, errors.New("owner required")
		}
		if len(args) != 0 {
			return nil, errors.New("storage.key.status takes no arguments")
		}
		return s.Evidence.KeyStatus(), nil
	}
	if contains([]string{"principal.token.create", "principal.token.list", "principal.token.revoke"}, op) {
		return s.principalToken(principal, op, args)
	}
	if op == "capabilities" {
		return map[string]any{"projected_json_outcomes": map[string]any{"policy": "environment.json_outcome", "scope": "one protected complete browser-rendered JSON source; exact query/input binding; unauthenticated read-only GET", "validation": "2..20 distinct inputs, exact projection and successful input-bound broker operation", "limit_bytes": 64 << 10}, "structural_link_outcomes": map[string]any{"operation": "browser_links", "policy": "environment.link_outcome", "validation": "2..20 identical-input comparisons against distinct fresh completed protected DOM snapshots", "scope": "rendered nodes in DOM order; not viewport visibility, visual order or lack of occlusion", "max_snapshot_bytes": 4 << 20}, "audit": map[string]any{"operations": []string{"audit.query", "audit.status"}, "owner_only": true, "max_page_entries": 100, "max_scan_bytes": auditScanLimit, "scope": "completion metadata; synced writes with visible failure health; historical completeness unknown; cursors expire on restart"}, "site_login": s.siteLoginCapabilities(), "spaces_browser": s.spacesBrowserCapabilities(), "keyvault": map[string]any{"configured": s.Keyvault.Binary != "" && s.Keyvault.Home != "", "readiness_operation": "keyvault.check", "login_integrated": false, "scope": "owner-only read-only status; no setup, unlock, import, approval or login"}, "http_network_capture": map[string]any{"configured": s.HTTPNetworkPython != "" && s.HTTPNetworkHelper != "", "environment": "android_http_capture", "scope": "owned emulator selected literal HTTP origins; unselected traffic and CONNECT refused; no app/process attribution or TLS interception", "originals_operation": "evidence.network", "saved_http_workflows": "owned emulator protected HTTP/UI discovery to unauthenticated broker GET; fresh protected Android validation; routine runs without emulator", "runtime_probe_required": true}, "android_usb": map[string]any{"configured": s.AndroidUSBBridge != "" && s.AndroidPython != "" && s.AndroidADBAddress != "", "kind": "android-usb", "runtime_probe_required": true, "host_supported": runtime.GOOS == "darwin" && runtime.GOARCH == "arm64", "validation": "controlled physical Settings Battery UI and saved Go verified; arbitrary phone apps and hot-unplug recovery unverified", "scope": "single owner-declared shared device/account; protected Cua capture/tasks, Settings battery workflows and declared read-only android_policy interactive workflows; no authentication, remote host, streaming or Perfetto", "recovery": "local helper lease proof plus owner device-readiness assurance; never replay uncertain actions"}, "android_remote_capture": map[string]any{"configured": s.AndroidRemoteHost != nil, "environment_kind": "android-remote", "scope": "pinned SSH host mapping; shared external device; no authentication or automatic replay"}, "android_remote_host": map[string]any{"configured": s.AndroidRemoteHost != nil, "operation": "android.remote_host.check", "scope": "owner-only authenticated SSH inventory; pinned host key and fixed inventory command; no remote attachment, capture or ADB forwarding"}, "android_host": map[string]any{"configured": s.AndroidADBAddress != "", "operation": "android.host.check", "scope": "owner-only local ADB host inventory; no device commands; attachment uses separately configured USB or SSH adapters"}, "macos_native": s.macCapabilities(), "platform": runtime.GOOS, "host_check": "owner-only read-only Driver version and macOS app-daemon permission diagnostic; no prompts or adapter admission", "linux_space": map[string]any{"readiness_operation": "space.check", "configured": s.Spaces.Binary != "" && s.Spaces.Home != "" && s.Spaces.StateDir != "", "linux_dbus": map[string]any{"opt_in": "environment.linux_dbus", "scope": "initial bound-process session-bus unique names; protected decoded messages; serial associations and inferred action timing", "max_messages": 4096, "max_bytes": 8 << 20, "max_message_bytes": 65536, "guest_requires": []string{"busctl", "Python Gio"}}, "tools": desktopTools, "runtime": "configured Cua CLI 0.7.0, embedded Driver 0.38.0, running Linux Space via local QEMU or registered loopback direct connection", "scope": "exclusive coordinator Space lease; one exact pre-existing native window; protected UI and full-Space screenshots; app/VM retained", "tasks": true, "saved_workflows": true, "cleanup_verification": spaces.CleanupSupported(), "cleanup_scope": "owner-only matching recorded macOS or Linux MCP and observer client/group absence under Space lease; no guest action outcome or replay", "workflow_operations": []string{desktopReadOperation}, "workflow_policy": "interactive/cua desktop_policy string fields, or application-api/native dbus_policy string-to-JSON method; immutable policy, explicit operation grants and fresh protected UI comparison", "dbus_workflows": map[string]any{"policy": "environment.dbus_policy", "discovery": "completed same-environment protected matching method call", "validation": "2..20 distinct cases, separate completed capture started after version creation; protected exact JSON UI outcome under 15 minutes old; unchanged process/window epoch", "scope": "one owner-asserted read-only method; exact unique-owner calls; full last reply must match Go output; 32 calls per owned capture; no authentication or writes"}, "runtime_probe_required": true}, "browser": "Cua Driver 0.37.0; isolated profiles; runtime probe required", "capture": "one CDP page with configurable network, console and resource collectors and opt-in dedicated-worker descendants (16 sessions, four levels) and bounded WebSocket evidence; Cua PNGs; protected artifacts; completed Bench export", "browser_settings": map[string]any{"fields": []string{"viewport", "window", "timezone", "locale", "languages", "color_scheme"}, "scope": "owned page; Intl locale and page language preferences configured separately; HTTP rules have separate language preferences; no OS/browser chrome language; runtime acceptance and host window constraints checked"}, "evidence_search": map[string]any{"indexed_filters": []string{"account", "run", "action", "kind", "request", "process", "target", "session", "resource"}, "coverage_runs": searchCoverageRuns, "coverage_bytes_per_run": searchCoverageBytes, "scope": "account-scoped in-memory index rebuilt from journal; URL substring filtering uses public origin only for HTTP proxy flows; terminal coverage or explicit pending/unavailable context; not an atomic capture snapshot"}, "browser_collectors": collector.AvailableModules, "host_processes": map[string]any{"available": collector.ProcessTreeAvailable(), "opt_in": "environment.host_processes", "scope": "current-user owned browser or bound native app tree; root kernel birth identity; sampled parentage only; no request causality", "sample_seconds": 1, "max_processes": 64, "max_depth": 4, "max_events": 4096}, "websocket_capture": map[string]any{"opt_in": "cdp-websocket", "max_connections": 32, "max_events": 4096, "max_event_bytes": 1 << 20, "max_artifact_bytes": 8 << 20, "scope": "configured-origin observed sockets across page/admitted workers; protected raw events; no message reassembly or request/reply inference", "execution": "existing interactive Cua mode; no standalone WebSocket workflow transport"}, "worker_capture": map[string]any{"max_sessions": 16, "max_depth": 4, "scope": "owned-page dedicated-worker descendants with configured script origins; no shared/service/blob workers", "startup_gap": "workers never paused; events before domain and recursive attachment setup may be absent", "per_target_acceptance": "inspect coverage modules and missing counts"}, "browser_outcomes": map[string]any{"default": "exact visible JSON", "text_outcome": "owner-declared page and distinct visible text/integer fields or bounded ordered lists tied to separate visible counts; protected Cua evidence", "scope": "tasks and interactive/hybrid final checks; read-only HTTP validation from completed fresh capture; no general pixel/prose semantics"}, "android": map[string]any{"configured": s.AndroidPython != "" && s.AndroidBridge != "", "kind": "local emulator", "collectors": []string{"android-logcat", "android-perfetto"}, "workflow_operations": []string{batteryOperation}, "interactive_workflows": map[string]any{"policy": "environment.android_policy", "scope": "one owner-declared read-only reset/input/submit/JSON-result Cua operation; exact argument echo; printable ASCII; no authentication or replay", "validation": "completed protected discovery and 2..20 distinct fresh UI outcomes, then independent Cua/Go comparisons; immutable policy and interactive_operations grants", "verified_boundary": "controlled physical Settings battery workflow and digest-pinned owned-AVD catalog workflows verified; arbitrary apps unverified"}, "outcome_projections": []string{"android.battery.percent", "android.battery.full"}, "tools": androidTools, "scope": "one configured installed package; encrypted UI/log artifacts; opt-in main-process logcat stream; opt-in bounded ATrace window with protected device-wide binary and exact main-process report; pinned local processor required; explicit gaps", "runtime_probe_required": true}, "named_profile_shutdown": map[string]any{"available": runtime.GOOS == "darwin", "method": "bounded graceful close of exact owned browser before Cua cleanup", "fallback_reported": true, "verified_scope": "Cua 0.37.0 on tested macOS host; controlled persistent cookie and localStorage; not generic authentication or crash durability"}, "workflow_modes": []string{"http (macOS/Linux Go host; Linux requires Unix-capable source and broker transport; broker with fixed reads or individually approved controlled loopback writes; legacy direct loopback fixtures)", "interactive (macOS/Linux saved-Go boundary; native Cua host adapters retain their separate platform gates; Android declared reset/input/submit/JSON operation, macOS declared input/button outcomes or accessibility reads, Linux Space declared accessibility reads or browser fixed read-only Cua page/control policy, delegated UI grants, protected visible outcome validation and controlled same-browser sign-in recovery)", "hybrid (macOS/Linux saved-Go boundary; Cua host adapters retain their separate platform gates; combined fixed Cua and read-only HTTP operations, separate grants, protected visible outcome validation and controlled same-browser sign-in recovery)", "application-api (macOS/Linux saved-Go boundary; host adapters retain separate platform gates; configured Cua Android Settings battery read or owner-declared Linux D-Bus string-to-JSON read; native grants and fresh protected UI validation required)"}, "unavailable": []string{"production interactive and hybrid authentication", "production authenticated Go handoff", "Windows execution sandbox; Linux production authentication and broad application validation", "native desktop APIs beyond configured Linux D-Bus reads; native workflow mutations", "arbitrary physical-device app validation and separate physical remote-host validation", "Android authentication, native writes and generic app operations", "automatic sign-in recovery"}, "http_routing": "direct by default; owner-selected literal-address no-auth SOCKS5 for Go broker reads and bearer/cookie identity checks; local DNS/address policy and normal provider TLS; no direct fallback; Cua browser/VPN/device routes and authenticated proxies unavailable", "bearer_credentials": "owner private-file import; fixed identity verification; encrypted handoff storage; read-only HTTP broker injection; idle revision-guarded replacement and explicit same-job continuation; no OAuth refresh, passwords, Keyvault or production-provider validation", "execution_resources": workflow.ExecutionResources(), "execution_admission": s.executionAdmissionCapabilities(), "workflow_releases": "owner-selected sealed validated versions per account/name; expected revision required; named runs pin once; jobs/schedules retain explicit versions", "android_apps": "owner-only local signed base-APK import and immutable digest-pinned owned-emulator provisioning; installed bytes checked before actions; no USB install, automatic update, app-data clear or authentication", "authoring": "external agent submits Go source referencing captured evidence; no deterministic compiler"}, nil
	}
	if op == "account.create" {
		account = stringArg(args, "id")
		return s.createBrowserAccount(principal, args)
	}
	if op == "account.list" {
		return s.listAccounts(principal, args)
	}
	if op == "android.app.import" {
		return s.importAndroidApp(ctx, principal, args)
	}
	if op == "environment.put" {
		if principal != "owner" {
			return nil, errors.New("owner required")
		}
		var env Environment
		if e := decode(args, &env); e != nil {
			return nil, e
		}
		if e := validateEnvironment(env); e != nil {
			return nil, e
		}
		if e := s.validateRemoteAndroidAuthority(env); e != nil {
			return nil, e
		}
		if env.AndroidAPKSHA256 != "" {
			if _, _, e := s.androidApp(env.AndroidAPKSHA256, env.AndroidPackage); e != nil {
				return nil, e
			}
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if _, ok := s.state.Environments[env.ID]; ok {
			return nil, errors.New("environment is immutable; create a new configuration")
		}
		for _, v := range s.state.Environments {
			if env.AndroidRemote != nil && v.AndroidRemote != nil && env.AndroidRemote.HostID == v.AndroidRemote.HostID && env.AndroidRemote.DeviceID == v.AndroidRemote.DeviceID {
				return nil, errors.New("remote device mapping already belongs to an environment; shared storage is not account isolation")
			}
			if env.MacOS != nil && v.MacOS != nil && env.MacOS.BundleID == v.MacOS.BundleID {
				return nil, errors.New("native app bundle already belongs to an environment")
			}
			if env.Space != nil && v.Space != nil && env.Space.Name == v.Space.Name {
				return nil, errors.New("Space already belongs to an environment")
			}
			if env.AndroidUSBSerial != "" && v.AndroidUSBSerial == env.AndroidUSBSerial {
				return nil, errors.New("USB serial already belongs to an environment; a shared device is not separate account storage")
			}
			if env.Profile != "" && v.Profile == env.Profile {
				return nil, errors.New("persistent profile already belongs to an environment")
			}
		}
		s.state.Environments[env.ID] = env
		return env, s.save()
	}
	if op == "account.put" {
		if principal != "owner" {
			return nil, errors.New("owner required")
		}
		var a Account
		if e := decode(args, &a); e != nil {
			return nil, e
		}
		if !evidence.ValidID(a.ID) {
			return nil, errors.New("invalid account")
		}
		if a.CredentialMode != "" && a.CredentialMode != "bearer" && a.CredentialMode != scopedCookieMode {
			return nil, errors.New("credential_mode must be omitted, bearer or scoped-cookie")
		}
		if a.CookiePolicy != nil && a.CredentialMode != scopedCookieMode {
			return nil, errors.New("cookie_policy requires scoped-cookie mode")
		}
		if value, present := args["bearer_identity_claim"]; present && (value == nil || a.CredentialMode != "bearer" || !broker.ValidIdentityClaim(a.BearerIdentityClaim)) {
			return nil, errors.New("bearer_identity_claim requires bearer mode and 1..8 nonempty literal object keys")
		}
		if e := validateAccess(a); e != nil {
			return nil, e
		}
		a.State = "active"
		a.Updated = time.Now().UTC()
		a.Revision = 1
		a.ChangePending = false
		a.SessionCleanup = false
		a.ChangeError = ""
		s.mu.Lock()
		defer s.mu.Unlock()
		if _, ok := s.state.Environments[a.EnvironmentID]; !ok {
			return nil, errors.New("unknown environment")
		}
		if a.CredentialMode == "bearer" {
			if _, err := bearerIdentityRule(a, s.state.Environments[a.EnvironmentID]); err != nil {
				return nil, err
			}
		}
		if a.CredentialMode == scopedCookieMode {
			if _, _, err := scopedCookiePolicy(a, s.state.Environments[a.EnvironmentID]); err != nil {
				return nil, err
			}
		}
		if (isAndroidKind(s.state.Environments[a.EnvironmentID].Kind) || s.state.Environments[a.EnvironmentID].Kind == "linux-space" || s.state.Environments[a.EnvironmentID].Kind == "macos-native") && (a.ExpectedIdentity != "" || a.IdentityURL != "" || a.SignInURL != "" || len(a.HTTPOperations) > 0) {
			return nil, errors.New("native authentication and HTTP handoff are not implemented")
		}
		if e := validateInteractiveAccess(a, s.state.Environments[a.EnvironmentID]); e != nil {
			return nil, e
		}
		if e := validateNativeAccess(a, s.state.Environments[a.EnvironmentID]); e != nil {
			return nil, e
		}
		if e := validateHTTPAccess(a, s.state.Environments[a.EnvironmentID]); e != nil {
			return nil, e
		}
		if _, ok := s.state.Accounts[a.ID]; ok {
			return nil, errors.New("account is immutable")
		}
		for _, v := range s.state.Accounts {
			if v.EnvironmentID == a.EnvironmentID {
				return nil, errors.New("one account per environment")
			}
		}
		s.state.Accounts[a.ID] = a
		return a, s.save()
	}
	if op == "capture.verify_cleanup" {
		return s.verifyCaptureCleanup(ctx, principal, account, stringArg(args, "run_id"), args["device_ready_assurance"] == true)
	}
	if op == "account.get" {
		return s.accountView(principal, account)
	}
	if contains([]string{"account.access", "account.revoke", "account.disconnect", "account.reconnect", "account.session.clear"}, op) {
		return s.changeAccount(ctx, principal, account, op, args)
	}
	ctx, accountDone, a, env, e := s.admitAccount(ctx, principal, account, op)
	if e != nil {
		return nil, e
	}
	defer accountDone()
	if env.InteractivePolicy != nil && env.InteractivePolicy.CompositePage != nil && (strings.HasPrefix(op, "task.") || op == "schedule.create") {
		return nil, errors.New("tasks and schedules are not supported for composite browser policy")
	}
	if op == "workflow.build" || op == "workflow.validate" || op == "workflow.promote" {
		s.workflowLifecycle.Lock()
		defer s.workflowLifecycle.Unlock()
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	if op == "task.operator_action" && principal != "owner" {
		return nil, errors.New("owner required for operator control")
	}
	if op == "task.complete" && (isAndroidKind(env.Kind) || env.Kind == "linux-space" || env.Kind == "macos-native" || env.InteractivePolicy != nil && env.InteractivePolicy.TextOutcome != nil) && !allowedOperation(a, principal, "evidence.artifact") {
		return nil, errors.New("protected outcome verification requires evidence.artifact permission")
	}
	if env.Kind == "macos-native" {
		if (!inspectionOperation(op) && env.MacWorkflowPolicy == nil && env.AppleEventPolicy == nil && env.DesktopPolicy == nil && (strings.HasPrefix(op, "workflow.") || strings.HasPrefix(op, "schedule.") || strings.HasPrefix(op, "job."))) || contains([]string{"auth.handoff", "job.takeover", "job.continue", "job.approve", "job.reconcile"}, op) {
			return nil, errors.New("macOS workflow, authentication and automatic recovery integration is not implemented")
		}
		if contains([]string{"capture.action", "task.action", "task.operator_action", "task.continue"}, op) && !allowedOperation(a, principal, "evidence.artifact") {
			return nil, errors.New("native capture actions require evidence.artifact permission for unredacted window content")
		}
	}
	if env.Kind == "linux-space" && contains([]string{"auth.handoff", "job.takeover", "job.continue", "job.approve", "job.reconcile"}, op) {
		return nil, errors.New("Linux Space authentication and write recovery are not implemented")
	}
	if isAndroidKind(env.Kind) && (op == "auth.handoff" || op == "job.takeover" || op == "job.continue" || op == "job.approve" || op == "job.reconcile") {
		return nil, errors.New("Android authentication and write recovery are not yet implemented")
	}
	switch op {
	case "auth.login.request", "auth.login.continue", "auth.login.get":
		return s.siteLogin(ctx, principal, a, env, op, args)
	case "macos.api.call":
		return s.appleEventProbe(ctx, a, env, principal, args)
	case "account.credential.import":
		return s.importCredential(ctx, principal, a, env, args)
	case "account.credential.status":
		if principal != "owner" {
			return nil, errors.New("owner required")
		}
		return s.credentialStatus(a), nil
	case "workflow.promote":
		return s.promoteWorkflow(ctx, principal, a, env, args)
	case "workflow.resolve":
		return s.resolveWorkflow(account, stringArg(args, "workflow_name"))
	case "task.create", "task.get", "task.start", "task.action", "task.operator_action", "task.takeover", "task.continue", "task.complete", "task.cancel":
		return s.task(ctx, a, env, op, args)
	case "retention.put", "retention.get", "retention.run":
		if principal != "owner" {
			return nil, errors.New("owner required")
		}
		return s.retention(account, op, args)
	case "workflow.list", "task.list", "job.list":
		return s.listWork(account, op, args)
	case "job.approve":
		if principal != "owner" {
			return nil, errors.New("owner required")
		}
		return s.approveJob(a, env, args)
	case "job.reconcile":
		if principal != "owner" {
			return nil, errors.New("owner required")
		}
		return s.reconcileJob(ctx, a, env, stringArg(args, "job_id"))
	case "job.takeover", "job.continue":
		return s.recoverJob(ctx, a, env, op, args)
	case "auth.handoff":
		if a.CredentialMode == scopedCookieMode {
			for key := range args {
				if key != "account_id" && key != "run_id" {
					return nil, errors.New("scoped handoff uses immutable account policy; overrides are refused")
				}
			}
		}
		return s.handoff(ctx, a, env, stringArg(args, "run_id"))
	case "schedule.create", "schedule.get", "schedule.cancel":
		return s.schedule(principal, account, op, args)
	case "operations.network.discover":
		if !allowedOperation(a, principal, "evidence.network") {
			return nil, errors.New("network operation discovery requires evidence.network permission")
		}
		return s.discoverNetworkOperations(ctx, account, stringArg(args, "run_id"))
	case "operations.compare":
		return s.compareOperations(ctx, a, env, args)
	case "operations.discover":
		run := stringArg(args, "run_id")
		if run == "" {
			return nil, errors.New("run_id required")
		}
		return s.discoverOperations(account, run)
	case "evidence.search":
		var q evidence.Query
		if e = decode(args, &q); e != nil {
			return nil, e
		}
		return s.searchEvidence(ctx, account, q)
	case "evidence.network":
		return s.networkArtifact(account, args)
	case "evidence.artifact":
		return s.artifact(account, args)
	case "evidence.delete":
		if principal != "owner" {
			return nil, errors.New("owner required")
		}
		run := stringArg(args, "run_id")
		s.mu.Lock()
		_, busy := s.captures[run]
		busy = busy || activeCapture(s.state.Captures[run].State) || s.state.Captures[run].cleanupUnresolved()
		s.mu.Unlock()
		if busy {
			return nil, errors.New("stop capture and verify unresolved cleanup before deletion")
		}
		return map[string]any{"deleted_run": run}, s.Evidence.DeleteRun(account, run)
	case "capture.get":
		return s.captureRecord(account, stringArg(args, "run_id"))
	case "capture.start":
		return s.startCaptureContext(ctx, a, env)
	case "capture.action":
		if stringArg(args, "tool") == "browser_json_snapshot" && principal != "owner" {
			return nil, errors.New("composite discovery observation requires owner")
		}
		if contains([]string{"browser_links", "browser_json_snapshot"}, stringArg(args, "tool")) && !allowedOperation(a, principal, "evidence.artifact") {
			return nil, errors.New("protected browser observation requires evidence.artifact permission")
		}
		if principal == "owner" {
			return s.actionFor(ctx, account, env, args, "operator")
		}
		return s.action(ctx, account, env, args)
	case "capture.stop":
		return s.stopCapture(account, stringArg(args, "run_id"))
	case "workflow.create":
		var spec workflow.Spec
		if e = decode(args, &spec); e != nil {
			return nil, e
		}
		if e = scopedCookieWorkflow(a, spec); e != nil {
			return nil, e
		}
		if a.CredentialMode == "bearer" && (spec.Mode != "http" || spec.Transport != "broker" || !spec.ReadOnly || !spec.RequiresAuth) {
			return nil, errors.New("bearer accounts require authenticated read-only HTTP broker workflows")
		}

		if a.ExpectedIdentity != "" && !spec.RequiresAuth {
			return nil, errors.New("identity-bound account requires authenticated workflow")
		}
		if spec.RequiresAuth && !browserWorkflowMode(spec.Mode) {
			u, e := url.Parse(a.IdentityURL)
			if e != nil || a.ExpectedIdentity == "" || len(spec.AllowedOrigins) != 1 || spec.AllowedOrigins[0] != u.Scheme+"://"+u.Host {
				return nil, errors.New("authenticated workflow must use the identity origin only")
			}
		}
		for _, origin := range spec.AllowedOrigins {
			if !contains(env.Origins, origin) {
				return nil, errors.New("workflow origin is outside account environment")
			}
		}
		if (env.Kind == "linux-space" || env.Kind == "macos-native") && spec.Mode == "application-api" {
			hash := dbusPolicyHash(env)
			if env.Kind == "macos-native" {
				hash = appleEventPolicyHash(env)
			}
			if spec.NativePolicySHA256 != "" && spec.NativePolicySHA256 != hash {
				return nil, errors.New("native policy binding mismatch")
			}
			spec.NativePolicySHA256 = hash
			if !allowedOperation(a, principal, "evidence.artifact") {
				return nil, errors.New("D-Bus discovery admission requires evidence.artifact permission")
			}
		}
		if env.JSONOutcome != nil {
			hash := jsonOutcomePolicyHash(env)
			if spec.JSONOutcomePolicySHA256 != "" && spec.JSONOutcomePolicySHA256 != hash {
				return nil, errors.New("JSON outcome policy binding mismatch")
			}
			spec.JSONOutcomePolicySHA256 = hash
			if !allowedOperation(a, principal, "evidence.artifact") {
				return nil, errors.New("JSON outcome discovery requires evidence.artifact permission")
			}
		}
		if spec.Mode == "hybrid" {
			hash := hybridPolicyHash(env)
			if spec.HybridPolicySHA256 != "" && spec.HybridPolicySHA256 != hash {
				return nil, errors.New("hybrid policy binding mismatch")
			}
			spec.HybridPolicySHA256 = hash
		}
		if spec.Mode == "interactive" {
			hash := interactivePolicyHash(env)
			if spec.InteractivePolicySHA256 != "" && spec.InteractivePolicySHA256 != hash {
				return nil, errors.New("interactive policy binding mismatch")
			}
			spec.InteractivePolicySHA256 = hash
		}
		if isAndroidKind(env.Kind) && spec.Mode == "http" {
			hash := androidHTTPPolicyHash(env)
			if spec.HTTPOutcomePolicySHA256 != "" && spec.HTTPOutcomePolicySHA256 != hash {
				return nil, errors.New("HTTP outcome policy binding mismatch")
			}
			spec.HTTPOutcomePolicySHA256 = hash
			if !allowedOperation(a, principal, "evidence.artifact") || !allowedOperation(a, principal, "evidence.network") {
				return nil, errors.New("Android HTTP discovery requires evidence.artifact and evidence.network permissions")
			}
		}
		if _, e := authorizedWorkflowRules(a, env, principal, spec); e != nil {
			return nil, e
		}
		for _, ref := range spec.Evidence {
			parts := strings.Split(ref, "/")
			if len(parts) != 2 {
				return nil, errors.New("evidence refs use run_id/event_id")
			}
			_, found, readErr := s.Evidence.Find(account, parts[0], parts[1])
			if readErr != nil {
				return nil, readErr
			}
			if !found {
				return nil, errors.New("referenced evidence is unavailable in account scope")
			}
		}
		if env.InteractivePolicy != nil && env.InteractivePolicy.CompositePage != nil {
			if !allowedOperation(a, principal, "evidence.artifact") {
				return nil, errors.New("composite discovery admission requires evidence.artifact permission")
			}
			if err := s.requireCompositeDiscovery(account, env, spec); err != nil {
				return nil, err
			}
		}
		if env.Kind == "linux-space" && spec.Mode == "application-api" {
			if err := s.dbusDiscovery(a, env, spec); err != nil {
				return nil, err
			}
		}
		if env.Kind == "macos-native" {
			if !allowedOperation(a, principal, "evidence.artifact") {
				return nil, errors.New("macOS discovery admission requires evidence.artifact permission")
			}
			var err error
			if spec.Mode == "application-api" {
				err = s.appleEventDiscovery(a, env, spec)
			} else {
				err = s.macWorkflowDiscovery(a, env, spec)
			}
			if err != nil {
				return nil, err
			}
		}
		if isAndroidKind(env.Kind) && spec.Mode == "interactive" {
			if !allowedOperation(a, principal, "evidence.artifact") {
				return nil, errors.New("Android discovery admission requires evidence.artifact permission")
			}
			if err := s.androidWorkflowDiscovery(a, env, spec); err != nil {
				return nil, err
			}
		}
		if isAndroidKind(env.Kind) && spec.Mode == "http" {
			if e := s.androidHTTPDiscovery(a, env, spec); e != nil {
				return nil, e
			}
		}
		return s.Workflows.Create(spec)
	case "workflow.get", "workflow.build", "workflow.validate", "workflow.run":
		id := stringArg(args, "version_id")
		if op == "workflow.run" {
			_, hasID := args["version_id"]
			_, hasName := args["workflow_name"]
			if hasID == hasName {
				return nil, errors.New("supply exactly one of version_id or workflow_name")
			}
			if hasName {
				release, err := s.resolveWorkflow(account, stringArg(args, "workflow_name"))
				if err != nil {
					return nil, err
				}
				id = release.VersionID
			}
		}
		v, e := s.Workflows.Get(id)
		if e != nil || v.Spec.AccountID != account {
			return nil, errors.New("workflow unavailable in account scope")
		}
		switch op {
		case "workflow.get":
			return v, nil
		case "workflow.build":
			return s.Workflows.Build(ctx, id)
		case "workflow.validate":
			if len(v.Spec.InputSchema) > 0 {
				var checks []workflow.Validation
				if err := decode(args["cases"], &checks); err != nil {
					return nil, err
				}
				for _, c := range checks {
					if err := workflow.ValidateInput(v.Spec, c.Input); err != nil {
						return nil, err
					}
					if len(c.Expected) > 0 {
						if err := workflow.ValidateOutput(v.Spec, c.Expected); err != nil {
							return nil, err
						}
					}
				}
			}
			if !v.SealedAt.IsZero() {
				return nil, errors.New("released version is sealed; create a new version")
			}
			if v.Spec.ReadOnly {
				ticket, err := s.reserveExecution(v.Spec)
				if err != nil {
					return nil, err
				}
				defer ticket.Release()
				if err = ticket.Wait(ctx); err != nil {
					return nil, err
				}
				s.mu.Lock()
				closing := s.closing
				s.mu.Unlock()
				if closing {
					return nil, errors.New("service is shutting down")
				}
			}
			if isAndroidKind(env.Kind) && v.Spec.Mode == "http" {
				return s.validateAndroidHTTP(ctx, a, env, principal, v, args)
			}
			if isAndroidKind(env.Kind) && v.Spec.Mode == "interactive" {
				return s.validateAndroidWorkflow(ctx, a, env, principal, v, args)
			}
			if env.Kind == "macos-native" && v.Spec.Mode == "interactive" {
				return s.validateMacWorkflow(ctx, a, env, principal, v, args)
			}
			if env.Kind == "linux-space" && v.Spec.Mode == "interactive" {
				return s.validateDesktop(ctx, a, env, principal, v, args)
			}
			if browserWorkflowMode(v.Spec.Mode) {
				return s.validateInteractive(ctx, a, env, principal, v, args)
			}
			if v.Spec.Mode == "application-api" {
				if env.Kind == "macos-native" {
					return s.validateAppleEvent(ctx, a, env, principal, v, args)
				}
				if env.Kind == "linux-space" {
					return s.validateDBus(ctx, a, env, principal, v, args)
				}
				return s.validateNative(ctx, a, env, principal, v, args)
			}
			rules, e := authorizedHTTPRules(a, env, principal, v.Spec)
			if e != nil {
				return nil, e
			}
			var cases []workflow.Validation
			if e = decode(args["cases"], &cases); e != nil {
				return nil, e
			}
			if !allowedOperation(a, principal, "evidence.artifact") {
				return nil, errors.New("browser outcome validation requires evidence.artifact permission")
			}
			if env.JSONOutcome != nil {
				for _, test := range cases {
					if !s.matchStoredJSONOutcome(account, env, v, test, rules) {
						return nil, errors.New("expected JSON does not match a fresh protected input-bound browser observation")
					}
				}
				return s.Workflows.ValidateProjectedAuthorized(ctx, id, cases, rules, func(input json.RawMessage, r []broker.Rule) ([]broker.Rule, error) {
					return boundJSONRules(env.JSONOutcome, input, r)
				})
			}
			if env.LinkOutcome != nil {
				if !v.Spec.ReadOnly || v.Spec.RequiresAuth || v.Spec.Transport != "broker" || a.ExpectedIdentity != "" {
					return nil, errors.New("link outcome validation requires unauthenticated read-only broker workflow")
				}
				for _, test := range cases {
					if !s.matchStoredLinkOutcome(account, env, v, test.OutcomeEvidence, test.Expected) {
						return nil, errors.New("expected links do not match a fresh protected structural DOM observation")
					}
				}
				return s.Workflows.ValidateRepeatedAuthorized(ctx, id, cases, "", rules)
			}
			if env.InteractivePolicy != nil && env.InteractivePolicy.TextOutcome != nil && !v.Spec.ReadOnly {
				return nil, errors.New("text outcome validation requires read-only HTTP")
			}
			for _, test := range cases {
				parts := strings.Split(test.OutcomeEvidence, "/")
				if len(parts) != 2 {
					return nil, errors.New("validation requires outcome_evidence run/event reference")
				}
				for _, ref := range v.Spec.Evidence {
					if strings.HasPrefix(ref, parts[0]+"/") {
						return nil, errors.New("validation needs a fresh capture session distinct from discovery")
					}
				}
				found := s.matchStoredBrowserOutcome(account, env, test.OutcomeEvidence, test.Expected)
				if !found {
					return nil, errors.New("expected outcome does not match a successful browser observation in this account")
				}
			}
			if !v.Spec.ReadOnly {
				return s.prepareWriteValidation(a, env, principal, v, cases)
			}
			sessionJSON := ""
			if v.Spec.RequiresAuth {
				material, e := s.session(ctx, a)
				if e != nil {
					return nil, e
				}
				b, _ := json.Marshal(material)
				sessionJSON = string(b)
			}
			return s.Workflows.ValidateAuthorized(ctx, id, cases, sessionJSON, rules)
		case "workflow.run":
			input, _ := json.Marshal(args["input"])
			return s.enqueue(a, env, principal, id, input)
		}
	case "job.cancel":
		return s.cancelJob(ctx, account, stringArg(args, "job_id"))
	case "job.get":
		s.mu.Lock()
		defer s.mu.Unlock()
		j, ok := s.state.Jobs[stringArg(args, "job_id")]
		if !ok || j.AccountID != account {
			return nil, errors.New("job unavailable")
		}
		return j, nil

	}
	return nil, errors.New("unsupported operation: " + op)
}
func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}
func (s *Service) startCapture(a Account, env Environment) (any, error) {
	return s.startCaptureContext(s.ctx, a, env)
}
func (s *Service) startCaptureContext(requestCtx context.Context, a Account, env Environment) (any, error) {
	return s.startCaptureFor(requestCtx, a, env, "")
}
func (s *Service) startCaptureFor(requestCtx context.Context, a Account, env Environment, job string) (any, error) {
	if err := requestCtx.Err(); err != nil {
		return nil, err
	}
	if env.Kind == "macos-native" {
		return s.startMacCapture(requestCtx, a, env, job)
	}
	if env.Kind == "linux-space" {
		return s.startSpaceCapture(requestCtx, a, env, job)
	}
	if isAndroidKind(env.Kind) {
		return s.startAndroidCaptureFor(requestCtx, a, env, job)
	}
	run := evidence.ID()
	s.mu.Lock()
	if holder := s.leases[env.ID]; (job == "" && holder != "") || (job != "" && holder != job) {
		s.mu.Unlock()
		return nil, fmt.Errorf("environment leased by %s", holder)
	}
	if s.environmentCleanupPendingLocked(env.ID) {
		s.mu.Unlock()
		return nil, errors.New("prior capture cleanup remains unverified")
	}
	if job == "" {
		s.leases[env.ID] = run
	} else {
		j := s.state.Jobs[job]
		j.CaptureRunID = run
		s.state.Jobs[job] = j
	}
	s.state.Captures[run] = CaptureRecord{RunID: run, AccountID: a.ID, EnvironmentID: env.ID, State: "starting", Started: time.Now().UTC()}
	if env.BrowserRuntime == "spaces" {
		s.state.SpacesBrowserOwnership[run] = &cua.SpacesBrowserOwnership{HostOS: runtime.GOOS, Phase: "not-started"}
	}
	if e := s.save(); e != nil {
		if job == "" {
			delete(s.leases, env.ID)
		}
		s.mu.Unlock()
		return nil, e
	}
	s.mu.Unlock()
	ok := false
	cleanupError := ""
	defer func() {
		if !ok {
			s.mu.Lock()
			if job == "" {
				delete(s.leases, env.ID)
			}
			r := s.state.Captures[run]
			r.State = "failed"
			r.Error = "capture initialization failed"
			r.CleanupError = cleanupError
			r.Ended = time.Now().UTC()
			s.state.Captures[run] = r
			s.save()
			s.mu.Unlock()
		}
	}()
	ctx, cancel := context.WithTimeout(s.ctx, 30*time.Minute)
	// Finish bounded preparation before graceful cleanup if its requesting
	// principal is revoked. Killing Driver mid-launch can orphan its browser.
	prepareDeadline := time.AfterFunc(30*time.Second, cancel)
	defer prepareDeadline.Stop()
	var owned *cua.BrowserOwnership
	recordOwnership := func(ownership *cua.BrowserOwnership) error {
		s.mu.Lock()
		defer s.mu.Unlock()
		owned = ownership
		s.state.BrowserOwnership[run] = ownership
		r := s.state.Captures[run]
		r.ProcessID = ownership.PID
		s.state.Captures[run] = r
		return s.save()
	}
	var browser *cua.Browser
	var e error
	if env.BrowserRuntime == "spaces" {
		browser, e = s.prepareSpacesBrowser(ctx, run, env, &owned)
	} else {
		browser, e = cua.PrepareTracked(ctx, s.CuaBinary, "workflow-"+run, env.Profile, env.BrowserSettings, recordOwnership)
	}
	prepareDeadline.Stop()
	if e != nil {
		var cleanup *cua.CleanupError
		if errors.As(e, &cleanup) {
			cleanupError = cleanup.Error()
		}
		cancel()
		return nil, e
	}
	if e = requestCtx.Err(); e != nil {
		s.mu.Lock()
		record := s.state.Captures[run]
		record.ProcessID = browser.PID
		s.state.Captures[run] = record
		s.mu.Unlock()
		closeErr := browser.Close()
		if closeErr != nil {
			cleanupError = closeErr.Error()
		}
		cancel()
		return nil, errors.Join(e, closeErr)
	}
	scope := collector.Scope{RunID: run, AccountID: a.ID, EnvironmentID: env.ID, ProcessID: browser.PID}
	observer := &collector.CDP{Endpoint: browser.CDPEndpoint, Scope: scope, Store: s.Evidence, Modules: env.Collectors, Origins: env.Origins}
	if e = observer.Start(ctx); e != nil {
		closeErr := browser.Close()
		if closeErr != nil {
			cleanupError = closeErr.Error()
		}
		cancel()
		return nil, errors.Join(e, closeErr)
	}
	var processes *collector.ProcessTree
	modules := append([]string(nil), observer.Modules...)
	if env.HostProcesses {
		if owned == nil || owned.PID != browser.PID {
			e = errors.New("owned browser identity unavailable for process collector")
		} else {
			processes = &collector.ProcessTree{Scope: scope, Store: s.Evidence, Identity: owned.Identity, Links: observer.CurrentActionLinks}
			e = processes.Start(ctx)
		}
		if e != nil {
			_, observerErr := observer.Stop()
			closeErr := browser.Close()
			if closeErr != nil {
				cleanupError = closeErr.Error()
			}
			cancel()
			return nil, errors.Join(e, observerErr, closeErr)
		}
		modules = append(modules, collector.ProcessModule)
	}
	cap := &Capture{ProcessCollector: processes, WorkflowOwner: job, ctx: ctx, Browser: browser, Observer: observer, Scope: scope, cancel: cancel}
	s.mu.Lock()
	s.captures[run] = cap
	s.captureDone[run] = make(chan struct{})
	r := s.state.Captures[run]
	r.State = "running"
	r.ProcessID = browser.PID
	r.BrowserTargetID = browser.TargetID
	s.state.Captures[run] = r
	saveErr := s.save()
	s.mu.Unlock()
	if saveErr != nil {
		cleanupErr := s.finishOwnedWorkflowCapture(a.ID, run)
		ok = true // teardown owns the terminal record, including cleanup uncertainty
		return nil, errors.Join(saveErr, cleanupErr)
	}
	_, e = s.Evidence.Append(evidence.Event{RunID: run, AccountID: a.ID, EnvironmentID: env.ID, Kind: "capture.start", Data: map[string]any{"browser_settings": browser.Settings, "collectors": modules, "cdp_browser_version": observer.BrowserVersion, "capture_screenshots": env.CaptureScreenshots, "cua_version": browserDriverVersion(env), "browser_runtime": env.BrowserRuntime, "profile": env.Profile, "task": "agent-driven discovery"}}, nil)
	if e != nil {
		cleanupErr := s.finishOwnedWorkflowCapture(a.ID, run)
		ok = true
		return nil, errors.Join(e, cleanupErr)
	}
	ok = true
	s.workers.Add(1)
	go func() {
		defer s.workers.Done()
		if s.awaitBrowserCaptureEnd(run, cap, browser.SettingsDone()) {
			s.stopCapture(a.ID, run)
		}
	}()
	return map[string]any{"run_id": run, "binding": browser.Binding, "capabilities": map[string]any{"browser_settings": browser.Settings, "snapshot": true, "cdp_network": true, "screenshot": "Cua exact-tab PNG; explicit request or environment opt-in", "collectors": modules}}, nil
}

// Normal teardown closes the configuration socket too. Only unexpected loss
// while this capture still owns its map entry may cancel the Driver context.
func (s *Service) awaitBrowserCaptureEnd(run string, c *Capture, settingsDone <-chan struct{}) bool {
	select {
	case <-c.ctx.Done():
		return true
	case <-settingsDone:
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.captures[run] != c {
			return false
		}
		c.StopReason = "browser configuration session lost"
		c.cancel()
		return true
	}
}
func (s *Service) capture(account, run string) (*Capture, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.captures[run]
	if c == nil || c.Scope.AccountID != account {
		return nil, errors.New("capture unavailable")
	}
	return c, nil
}
func (s *Service) action(ctx context.Context, account string, env Environment, args map[string]any) (any, error) {
	return s.actionFor(ctx, account, env, args, "")
}
func (s *Service) actionFor(ctx context.Context, account string, env Environment, args map[string]any, owner string) (any, error) {
	if env.Kind == "macos-native" {
		return s.macAction(ctx, account, env, args)
	}
	if env.Kind == "linux-space" {
		return s.spaceAction(ctx, account, env, args)
	}
	if isAndroidKind(env.Kind) {
		return s.androidAction(ctx, account, env, args)
	}
	run := stringArg(args, "run_id")
	c, e := s.capture(account, run)
	if e != nil {
		return nil, e
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.ctx != nil {
		if err := c.ctx.Err(); err != nil {
			return nil, err
		}
	}

	if c.WorkflowOwner != "" && c.WorkflowOwner != owner {
		s.mu.Lock()
		recovery := owner == "operator" && c.RecoveryJobID != "" && c.RecoveryJobID == c.WorkflowOwner && s.state.Jobs[c.RecoveryJobID].State == "needs-sign-in"
		s.mu.Unlock()
		if !recovery {
			return nil, errors.New("capture is reserved by workflow execution")
		}
	}
	name := stringArg(args, "tool")
	if c.SiteLogin != nil {
		phase := c.SiteLogin.View().Phase
		if !(name == "get_browser_state" && (phase == "awaiting-approval" || phase == "filled-unverified")) && !(owner == "operator" && phase == "filled-unverified") {
			return nil, errors.New("capture is reserved for sign-in; complete owner approval and identity verification or stop capture")
		}
	}
	if c.TaskID != "" {
		s.mu.Lock()
		state := s.state.Tasks[c.TaskID].State
		s.mu.Unlock()
		if state != "running" && !(name == "get_browser_state" && contains([]string{"paused", "needs-sign-in", "verifying"}, state)) {
			return nil, errors.New("task is not running")
		}
	}
	if !contains([]string{"get_browser_state", "browser_navigate", "browser_click", "browser_type", "browser_links", "browser_json_snapshot"}, name) {
		return nil, errors.New("unsupported Cua tool")
	}
	params, _ := args["arguments"].(map[string]any)
	if params == nil {
		params = map[string]any{}
	}
	if name == "browser_links" {
		if len(params) != 0 {
			return nil, errors.New("browser_links takes no arguments")
		}
		return s.observeBrowserLinks(ctx, account, env, c)
	}
	if name == "browser_json_snapshot" {
		if len(params) != 1 || params["input"] == nil || c.TaskID != "" {
			return nil, errors.New("browser_json_snapshot requires only a bounded input object")
		}
		input, err := json.Marshal(params["input"])
		if err != nil || len(input) > 8192 {
			return nil, errors.New("invalid composite input")
		}
		contract, err := compositeDOMPolicy(env)
		if err != nil {
			return nil, err
		}
		return s.observeCompositeDOM(ctx, account, env, c, owner, input, contract)
	}
	for _, key := range []string{"pid", "window_id", "session", "target_id", "tab_id"} {
		if _, ok := params[key]; ok {
			return nil, errors.New("browser binding is coordinator-owned; remove " + key)
		}
	}
	if name == "browser_navigate" {
		u, e := url.Parse(stringArg(params, "url"))
		if e != nil || u.User != nil || !contains(env.Origins, u.Scheme+"://"+u.Host) {
			return nil, errors.New("navigation outside configured origins")
		}
	}
	limit := c.ActionLimit
	if limit == 0 {
		limit = 100
	}
	if c.Actions >= limit {
		return nil, errors.New("capture action budget exhausted")
	}
	stopCancellation := context.AfterFunc(ctx, c.cancel)
	defer stopCancellation()
	c.Actions++
	action := evidence.ID()
	before := ""
	if name != "get_browser_state" {
		if name != "browser_navigate" {
			if c.LastSnapshot == "" {
				return nil, errors.New("fresh Cua snapshot required before reference-based action")
			}
			v, err := s.Evidence.Append(evidence.Event{RunID: run, AccountID: account, EnvironmentID: env.ID, Kind: "ui.snapshot.before", Links: []evidence.Link{{ActionID: action, Basis: "latest explicit Cua snapshot; no intervening action", Status: "observed"}}, Data: map[string]any{"snapshot_ref": c.LastSnapshot, "basis": "latest explicit Cua observation; page may change asynchronously"}}, nil)
			if err != nil {
				return nil, err
			}
			before = run + "/" + v.ID
		} else {
			snapshot, images, err := c.Browser.CallMedia("get_browser_state", map[string]any{"snapshot_format": "semantic_v2", "include_screenshot": env.CaptureScreenshots})
			if err != nil {
				return nil, err
			}
			refs, err := s.saveImages(c, action, "before", images)
			if err != nil {
				return nil, err
			}
			v, err := s.Evidence.Append(evidence.Event{RunID: run, AccountID: account, EnvironmentID: env.ID, Kind: "ui.snapshot.before", Links: []evidence.Link{{ActionID: action, Basis: "Cua observation before coordinator-issued action", Status: "observed"}}, Data: map[string]any{"result": withoutImages(snapshot), "images": refs}}, nil)
			if err != nil {
				return nil, err
			}
			before = run + "/" + v.ID
		}
		c.LastSnapshot = ""
	}
	start := time.Now().UTC()
	c.Observer.BeginAction(action)
	defer c.Observer.EndAction()
	_, e = s.Evidence.Append(evidence.Event{RunID: run, AccountID: account, EnvironmentID: env.ID, Kind: "action.start", Clock: evidence.Clock{Source: "host-wall", Normalized: start, Basis: "same host"}, Links: []evidence.Link{{ActionID: action, Basis: "coordinator-issued identifier", Status: "observed"}}, Data: map[string]any{"tool": name, "arguments": params, "before_state": before}}, nil)
	if e != nil {
		return nil, e
	}
	if name == "get_browser_state" && env.CaptureScreenshots {
		copy := map[string]any{}
		for k, v := range params {
			copy[k] = v
		}
		copy["include_screenshot"] = true
		params = copy
	}
	if name == "get_browser_state" {
		c.LastSnapshot = ""
	}
	r, images, e := c.Browser.CallMedia(name, params)
	e = errors.Join(e, ctx.Err())
	if c.ctx != nil {
		e = errors.Join(e, c.ctx.Err())
	}
	imageRefs, mediaErr := s.saveImages(c, action, "observation", images)
	e = errors.Join(e, mediaErr)
	if requested, _ := params["include_screenshot"].(bool); requested && name == "get_browser_state" && e == nil && len(imageRefs) == 0 {
		e = errors.New("Cua returned no image for requested screenshot")
	}
	if r != nil {
		r = withoutImages(r).(map[string]any)
	}
	raw, _ := json.Marshal(r)
	data := map[string]any{"tool": name, "result": r, "succeeded": e == nil, "images": imageRefs}
	if e != nil {
		data["error"] = e.Error()
	}
	event, saveErr := s.Evidence.Append(evidence.Event{RunID: run, AccountID: account, EnvironmentID: env.ID, Kind: "action.end", Clock: evidence.Clock{Source: "host-wall", Normalized: time.Now().UTC(), Basis: "same host"}, Links: []evidence.Link{{ActionID: action, Basis: "coordinator-issued identifier", Status: "observed"}}, Data: data}, raw)
	if e != nil {
		return nil, e
	}
	if saveErr != nil {
		return nil, saveErr
	}
	if name == "get_browser_state" {
		c.LastSnapshot = run + "/" + event.ID
	}
	return map[string]any{"action_id": action, "evidence_ref": run + "/" + event.ID, "result": evidence.Redact(r), "images": imageRefs, "before_state": before}, nil
}
func (s *Service) stopCapture(account, run string) (any, error) {
	s.mu.Lock()
	c := s.captures[run]
	if c == nil || c.Scope.AccountID != account {
		s.mu.Unlock()
		return nil, errors.New("capture unavailable")
	}
	delete(s.captures, run)
	done := s.captureDone[run]
	defer func() {
		s.mu.Lock()
		if done != nil {
			close(done)
			delete(s.captureDone, run)
		}
		s.mu.Unlock()
	}()
	shuttingDown := s.closing
	stopReason := c.StopReason
	r := s.state.Captures[run]
	r.State = "stopping"
	s.state.Captures[run] = r
	s.save()
	s.mu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	interrupted := c.ctx.Err() != nil || shuttingDown || stopReason != ""
	var loginSaveErr error
	s.mu.Lock()
	if login, ok := s.state.SiteLogins[run]; ok {
		login.Attempt = keyvault.InterruptLogin(login.Attempt)
		s.state.SiteLogins[run] = login
		loginSaveErr = s.save()
	}
	s.mu.Unlock()
	var coverage evidence.Coverage
	var err, closeErr error
	if c.MacOS != nil {
		coverage = c.Coverage
		coverage.Missing = map[string]uint64{}
		if c.ProcessCollector != nil {
			processes, processErr := c.ProcessCollector.Stop()
			err = errors.Join(err, processErr)
			coverage.Events += processes.Events
			coverage.Dropped += processes.Dropped
			for key, count := range processes.Missing {
				coverage.Missing[collector.ProcessModule+"."+key] += count
			}
			coverage.Modules[collector.ProcessModule] = processes.Modules[collector.ProcessModule]
			coverage.Limitations = append(coverage.Limitations, processes.Limitations...)
		}
		if c.MacLogCollector != nil {
			logs, logErr := c.MacLogCollector.Stop()
			err = errors.Join(err, logErr)
			coverage.Events += logs.Events
			coverage.Dropped += logs.Dropped
			for k, n := range logs.Missing {
				coverage.Missing[collector.MacLogModule+"."+k] += n
			}
			coverage.Modules[collector.MacLogModule] = logs.Modules[collector.MacLogModule]
			coverage.Limitations = append(coverage.Limitations, logs.Limitations...)
		}
		closeErr = c.MacOS.Close()
		if closeErr == nil && s.nativeCheckpointBoundary != nil {
			s.nativeCheckpointBoundary(run, "fence-cleared")
		}
		coverage.Stopped = time.Now().UTC()
	} else if c.Desktop != nil {
		coverage = c.Coverage
		coverage.Missing = map[string]uint64{}
		if c.DBusRPC != nil || c.DBusRPCError != nil {
			rpcErr := c.DBusRPCError
			if c.DBusRPC != nil {
				rpcErr = errors.Join(rpcErr, c.DBusRPC.Close())
			}
			err = errors.Join(err, rpcErr)
			var uncertain *spaces.CleanupError
			if errors.As(rpcErr, &uncertain) {
				closeErr = errors.Join(closeErr, uncertain)
			}
		}
		if c.DBusCollector != nil {
			observed, observerErr := c.DBusCollector.Stop()
			err = errors.Join(err, observerErr)
			var uncertain *spaces.CleanupError
			if errors.As(observerErr, &uncertain) {
				closeErr = errors.Join(closeErr, uncertain)
			}
			coverage.Events += observed.Events
			coverage.Dropped += observed.Dropped
			for k, n := range observed.Missing {
				coverage.Missing["linux-dbus."+k] += n
			}
			coverage.Modules["linux-dbus"] = observed.Modules["linux-dbus"]
			coverage.Limitations = append(coverage.Limitations, observed.Limitations...)
		}
		closeErr = errors.Join(closeErr, c.Desktop.Close())
		coverage.Stopped = time.Now().UTC()
	} else if c.Android != nil {
		coverage = c.Coverage
		coverage.Missing = map[string]uint64{}
		if c.PerfettoCollector != nil {
			trace, traceErr := c.PerfettoCollector.Stop()
			err = errors.Join(err, traceErr)
			closeErr = errors.Join(closeErr, traceErr)
			coverage.Events += trace.Events
			coverage.Dropped += trace.Dropped
			for key, count := range trace.Missing {
				coverage.Missing[key] += count
			}
			coverage.Modules["android-perfetto"] = trace.Modules["android-perfetto"]
			coverage.Limitations = append(coverage.Limitations, trace.Limitations...)
		}
		if c.NativeCollector != nil {
			logs, logErr := c.NativeCollector.Stop()
			err = errors.Join(err, logErr)
			closeErr = errors.Join(closeErr, logErr)
			coverage.Events += logs.Events
			coverage.Dropped += logs.Dropped
			for key, count := range logs.Missing {
				coverage.Missing[key] += count
			}
			coverage.Modules["android-logcat"] = "streamed"
			if logErr != nil {
				coverage.Modules["android-logcat"] = "failed"
			}
			coverage.Limitations = append(coverage.Limitations, logs.Limitations...)
		}
		closeErr = errors.Join(closeErr, c.Android.Close())
		if c.HTTPCollector != nil {
			network, networkErr := c.HTTPCollector.Stop()
			err = errors.Join(err, networkErr)
			closeErr = errors.Join(closeErr, networkErr, s.closeHTTPCheckpoint(run))
			coverage.Events += network.Events
			coverage.Dropped += network.Dropped
			for key, n := range network.Missing {
				coverage.Missing["http-proxy."+key] += n
			}
			coverage.Modules["http-proxy"] = "captured"
			if networkErr != nil {
				coverage.Modules["http-proxy"] = "failed"
			}
			coverage.Limitations = append(coverage.Limitations, network.Limitations...)
		}
		coverage.Stopped = time.Now().UTC()
	} else {
		coverage, err = c.Observer.Stop()
		if c.ProcessCollector != nil {
			processes, processErr := c.ProcessCollector.Stop()
			err = errors.Join(err, processErr)
			coverage.Events += processes.Events
			coverage.Dropped += processes.Dropped
			for key, count := range processes.Missing {
				coverage.Missing[collector.ProcessModule+"."+key] += count
			}
			coverage.Modules[collector.ProcessModule] = processes.Modules[collector.ProcessModule]
			coverage.Limitations = append(coverage.Limitations, processes.Limitations...)
		} else {
			coverage.Modules[collector.ProcessModule] = "disabled"
		}
		coverage.Stopped = time.Now().UTC()
		closeErr = c.Browser.Close()
		s.mu.Lock()
		shutdownRecord := s.state.Captures[run]
		shutdownRecord.ProfileShutdown = c.Browser.Shutdown
		s.state.Captures[run] = shutdownRecord
		s.mu.Unlock()
	}
	c.cancel()
	s.mu.Lock()
	if w := s.state.Captures[run].AppleWorker; w != nil && !w.Closed {
		closeErr = errors.Join(closeErr, errors.New("Apple Event worker closure checkpoint unresolved"))
	}
	err = errors.Join(err, closeErr, loginSaveErr)
	if closeErr != nil {
		record := s.state.Captures[run]
		record.CleanupError = closeErr.Error()
		s.state.Captures[run] = record
	}
	if s.leases[c.Scope.EnvironmentID] == run {
		delete(s.leases, c.Scope.EnvironmentID)
	}
	s.mu.Unlock()
	state := "completed"
	message := ""
	if err != nil {
		state = "failed"
		message = err.Error()
	}
	if interrupted {
		state = "interrupted"
		message = "capture canceled or service shutting down; trailing evidence may be unavailable"
		if stopReason != "" {
			message = stopReason
		}
		err = errors.Join(err, errors.New(message))
	}
	if e := s.terminalCapture(run, state, message, &coverage); e != nil {
		return nil, e
	}
	data := map[string]any{"coverage": coverage, "state": state}
	if c.Browser != nil && c.Browser.Shutdown != nil {
		data["profile_shutdown"] = c.Browser.Shutdown
	}
	if err != nil {
		data["error"] = err.Error()
	}
	_, e := s.Evidence.Append(evidence.Event{RunID: run, AccountID: account, EnvironmentID: c.Scope.EnvironmentID, Kind: "capture.coverage", Data: data}, nil)
	if e != nil {
		return nil, e
	}
	return data, err
}
func (s *Service) enqueue(a Account, env Environment, principal, id string, input json.RawMessage) (Job, error) {
	v, err := s.Workflows.Get(id)
	if err != nil {
		return Job{}, err
	}
	if err := workflow.ValidateInput(v.Spec, input); err != nil {
		return Job{}, err
	}
	if !v.Spec.ReadOnly {
		jobs, err := s.prepareWrites(a, env, principal, id, []json.RawMessage{input}, nil)
		if err != nil {
			return Job{}, err
		}
		return jobs[0], nil
	}
	j := Job{Principal: principal, ID: evidence.ID(), AccountID: a.ID, VersionID: id, State: "queued", Input: input, Created: time.Now().UTC(), Updated: time.Now().UTC()}
	return s.launchJob(a, env, j)
}
func (s *Service) launchJob(a Account, env Environment, j Job) (Job, error) {
	return s.launchJobWithCapture(a, env, j, nil)
}

// resumed, when non-nil, is locked by the recovery coordinator before s.mu.
func (s *Service) launchJobWithCapture(a Account, env Environment, j Job, resumed *Capture) (Job, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing {
		return Job{}, errors.New("service is shutting down")
	}
	if current, ok := s.state.Accounts[a.ID]; !ok || current.State == "disconnected" || current.Revision != a.Revision || s.activityLocked(a.ID).blocked {
		return Job{}, errors.New("account authority is unavailable")
	}
	if j.Principal == "" || !allowedOperation(a, j.Principal, jobExecutionOperation(j)) {
		return Job{}, errors.New("job creator no longer has execution authority")
	}
	v, err := s.Workflows.Get(j.VersionID)
	if err != nil || v.Spec.AccountID != a.ID {
		return Job{}, errors.New("workflow unavailable in account scope")
	}
	if _, err = authorizedWorkflowRules(a, env, j.Principal, v.Spec); err != nil {
		return Job{}, err
	}
	if (v.Spec.Mode == "application-api" || browserWorkflowMode(v.Spec.Mode)) && (!v.Built || !v.Validated) {
		return Job{}, errors.New("UI execution requires a built and validated workflow")
	}
	if existing, ok := s.state.Jobs[j.ID]; ok && existing.State == "canceled" {
		return Job{}, errors.New("job was canceled")
	}
	if !v.Spec.ReadOnly {
		existing, ok := s.state.Jobs[j.ID]
		if !ok || existing.State != "needs-approval" || j.ApprovedAt.IsZero() || existing.Transaction != nil {
			return Job{}, errors.New("fresh owner approval required; submitted jobs cannot be replayed")
		}
		if err = s.checkPlanLocked(a, env, j); err != nil {
			return Job{}, err
		}
	}
	if resumed != nil {
		if !browserWorkflowMode(v.Spec.Mode) || s.state.Jobs[j.ID].State != "needs-sign-in" || s.captures[j.CaptureRunID] != resumed || resumed.RecoveryJobID != j.ID || resumed.WorkflowOwner != j.ID || s.leases[env.ID] != j.CaptureRunID || s.state.Captures[j.CaptureRunID].State != "running" || resumed.ctx.Err() != nil {
			return Job{}, errors.New("original interactive recovery capture unavailable")
		}
	} else if s.leases[env.ID] != "" {
		return Job{}, errors.New("environment busy or prior cleanup unverified")
	}
	if s.environmentCleanupPendingLocked(env.ID) {
		return Job{}, errors.New("environment busy or prior cleanup unverified")
	}
	ticket, err := s.reserveExecution(v.Spec)
	if err != nil {
		return Job{}, err
	}
	launched := false
	defer func() {
		if !launched {
			ticket.Release()
		}
	}()
	memory, _ := workflow.ExecutionMemoryMiB(v.Spec)
	j.Admission = &ExecutionAdmission{MemoryMiB: memory, QueuedAt: time.Now().UTC()}
	ctx, cancel := context.WithCancel(s.ctx)
	s.cancels[j.ID] = cancel
	s.leases[env.ID] = j.ID
	j.State = "queued"
	j.InteractiveRecovery = false
	j.Error = ""
	j.Updated = time.Now().UTC()
	oldJob := s.state.Jobs[j.ID]
	s.state.Jobs[j.ID] = j
	if e := s.save(); e != nil {
		delete(s.cancels, j.ID)
		delete(s.leases, env.ID)
		if resumed != nil {
			s.leases[env.ID] = j.CaptureRunID
			s.state.Jobs[j.ID] = oldJob
		}
		cancel()
		return Job{}, e
	}
	if resumed != nil {
		resumed.RecoveryJobID = ""
	}
	s.workers.Add(1)
	done := make(chan struct{})
	s.jobDone[j.ID] = done
	launched = true
	go func() {
		defer s.workers.Done()
		defer func() {
			// Cancellation and shutdown must not report a joined worker until
			// its execution reservation is available to the next request.
			ticket.Release()
			s.mu.Lock()
			delete(s.jobDone, j.ID)
			close(done)
			s.mu.Unlock()
		}()
		s.runJob(ctx, cancel, a, env, j, ticket)
	}()
	return j, nil
}
func (s *Service) runJob(ctx context.Context, cancel context.CancelFunc, a Account, env Environment, j Job, ticket *admission.Ticket) {
	defer cancel()
	defer s.auditWorker(j.ID)
	waitErr := ticket.Wait(ctx)
	s.mu.Lock()
	current := s.state.Jobs[j.ID]
	if current.State == "canceled" {
		// A resumed job already owns a live browser even before this worker
		// starts. Join its teardown before releasing the environment lease.
		s.mu.Unlock()
		if j.CaptureRunID != "" {
			s.finishOwnedWorkflowCapture(a.ID, j.CaptureRunID)
		}
		s.mu.Lock()
		if s.leases[env.ID] == j.ID {
			delete(s.leases, env.ID)
		}
		delete(s.cancels, j.ID)
		s.mu.Unlock()
		return
	}
	e := waitErr
	if e == nil {
		e = ctx.Err()
	}
	if e == nil {
		latest := s.state.Accounts[a.ID]
		if latest.State == "disconnected" || latest.Revision != a.Revision || s.activityLocked(a.ID).blocked || !allowedOperation(latest, j.Principal, jobExecutionOperation(j)) {
			e = errors.New("account authority changed while awaiting execution capacity")
		}
		if e == nil && j.Plan != nil {
			e = s.checkPlanLocked(latest, env, current)
		}
	}
	if e == nil {
		current.State = "running"
		current.Updated = time.Now().UTC()
		if current.Admission != nil {
			receipt := *current.Admission
			admittedAt := current.Updated
			receipt.AdmittedAt = &admittedAt
			current.Admission = &receipt
		}
		s.state.Jobs[j.ID] = current
		e = s.save()
	}
	s.mu.Unlock()
	var r workflow.Result
	interactiveRun := false
	if e == nil {
		v, loadErr := s.Workflows.Get(j.VersionID)
		e = loadErr
		interactiveRun = loadErr == nil && browserWorkflowMode(v.Spec.Mode)
		sessionJSON := ""
		if e == nil && v.Spec.RequiresAuth && !browserWorkflowMode(v.Spec.Mode) {
			material, authErr := s.session(ctx, a)
			e = authErr
			if e == nil {
				b, _ := json.Marshal(material)
				sessionJSON = string(b)
			}
		}
		if e == nil && v.Spec.Mode == "application-api" {
			if env.Kind == "macos-native" {
				r, e = s.runAppleEventJob(ctx, a, env, j, v)
			} else if env.Kind == "linux-space" {
				r, e = s.runDBusJob(ctx, a, env, j, v)
			} else {
				r, e = s.runNativeJob(ctx, a, env, j, v)
			}
		} else if e == nil && isAndroidKind(env.Kind) && v.Spec.Mode == "interactive" {
			r, e = s.runAndroidWorkflowJob(ctx, a, env, j, v)
		} else if e == nil && env.Kind == "macos-native" && v.Spec.Mode == "interactive" {
			r, e = s.runMacWorkflowJob(ctx, a, env, j, v)
		} else if e == nil && env.Kind == "linux-space" && v.Spec.Mode == "interactive" {
			r, e = s.runDesktopJob(ctx, a, env, j, v)
		} else if e == nil && browserWorkflowMode(v.Spec.Mode) {
			r, e = s.runInteractiveJob(ctx, a, env, j, v)
		} else if e == nil {
			var rules []broker.Rule
			rules, e = authorizedWorkflowRules(a, env, j.Principal, v.Spec)
			if e == nil && env.JSONOutcome != nil {
				rules, e = boundJSONRules(env.JSONOutcome, j.Input, rules)
			}
			if e == nil {
				r, e = s.Workflows.RunApproved(ctx, j.VersionID, j.Input, j.Validation != nil, sessionJSON, rules, s.writeGrant(a, env, j))
			}
		}
	}
	// Resumed jobs already own a capture before loading the saved program or
	// persisting running state. Errors before the runtime must still join it.
	if e != nil && j.CaptureRunID != "" {
		s.mu.Lock()
		retained := s.state.Jobs[j.ID].InteractiveRecovery
		pending := s.captures[j.CaptureRunID] != nil || s.captureDone[j.CaptureRunID] != nil
		s.mu.Unlock()
		if !retained && pending {
			e = errors.Join(e, s.finishOwnedWorkflowCapture(a.ID, j.CaptureRunID))
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	current = s.state.Jobs[j.ID]
	if r.Broker != nil || r.Native != nil || r.Interactive != nil || r.Hybrid != nil {
		current.Result = &r
	}
	if current.State != "canceled" {
		if e != nil {
			current.State = "failed"
			if strings.HasPrefix(e.Error(), "needs-sign-in:") && (!interactiveRun || current.InteractiveRecovery) {
				current.State = "needs-sign-in"
			}
			current.Error = e.Error()
		} else {
			current.State = "completed"
			current.Result = &r
		}
	}
	if j.Plan != nil {
		if uncertain(current) {
			current.State = "needs-reconciliation"
			current.Error = "submission may have committed; independent reconciliation required before any retry"
		} else if e == nil && current.Transaction == nil {
			current.State = "failed"
			current.Error = "workflow returned without a verified submission"
		} else if current.State == "needs-sign-in" {
			current.ApprovedAt = time.Time{}
		}
		if current.Validation != nil && current.State == "completed" {
			c := *current.Validation
			c.Actual = r.Output
			c.Execution = r.Execution
			c.Broker = r.Broker
			c.At = time.Now().UTC()
			c.Match = equalJSON(r.Output, c.Expected)
			current.Validation = &c
			if _, err := s.Workflows.RecordValidation(j.VersionID, c); err != nil {
				current.State = "failed"
				current.Error = err.Error()
			} else if !c.Match {
				current.State = "failed"
				current.Error = "approved validation output did not match the fresh Cua outcome"
			}
		}
	}
	current.Updated = time.Now().UTC()
	s.state.Jobs[j.ID] = current
	delete(s.cancels, j.ID)
	if s.leases[env.ID] == j.ID {
		delete(s.leases, env.ID)
	}
	s.save()
}
