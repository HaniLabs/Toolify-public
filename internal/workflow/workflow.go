// Package workflow stores agent-authored Go sources and runs immutable versions.
package workflow

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/broker"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/jsonvalue"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/nativebroker"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/storage"
)

type Spec struct {
	JSONOutcomePolicySHA256 string          `json:"json_outcome_policy_sha256,omitempty"`
	InputSchema             json.RawMessage `json:"input_schema,omitempty"`
	OutputSchema            json.RawMessage `json:"output_schema,omitempty"`
	HTTPOutcomePolicySHA256 string          `json:"http_outcome_policy_sha256,omitempty"`
	NativePolicySHA256      string          `json:"native_policy_sha256,omitempty"`
	Supersedes              string          `json:"supersedes,omitempty"`
	HybridPolicySHA256      string          `json:"hybrid_policy_sha256,omitempty"`
	InteractivePolicySHA256 string          `json:"interactive_policy_sha256,omitempty"`
	Transport               string          `json:"transport,omitempty"`
	Operations              []string        `json:"operations,omitempty"`
	RequiresAuth            bool            `json:"requires_auth"`
	Name                    string          `json:"name"`
	Description             string          `json:"description"`
	Mode                    string          `json:"mode"`
	Source                  string          `json:"source"`
	Evidence                []string        `json:"evidence"`
	AccountID               string          `json:"account_id"`
	AllowedOrigins          []string        `json:"allowed_origins"`
	TimeoutSeconds          int             `json:"timeout_seconds"`
	MemoryMiB               int             `json:"memory_mib,omitempty"`
	CPUSeconds              int             `json:"cpu_seconds,omitempty"`
	ReadOnly                bool            `json:"read_only"`
}
type Version struct {
	// ValidationKind is empty for historical distinct-input validation. The
	// repeated_capture mode records fixed-input comparisons against separate
	// observations, and projected_json checks input-bound broker projections;
	// evidence authenticity is checked by the service.
	ValidationKind string       `json:"validation_kind,omitempty"`
	SealedAt       time.Time    `json:"sealed_at,omitempty"`
	Spec           Spec         `json:"spec"`
	ID             string       `json:"id"`
	Created        time.Time    `json:"created"`
	SourceSHA256   string       `json:"source_sha256"`
	BinarySHA256   string       `json:"binary_sha256,omitempty"`
	GoVersion      string       `json:"go_version,omitempty"`
	Built          bool         `json:"built"`
	Validated      bool         `json:"validated"`
	Validation     []Validation `json:"validation,omitempty"`
}
type Validation struct {
	Execution           *Execution           `json:"execution,omitempty"`
	Hybrid              *nativebroker.Report `json:"hybrid,omitempty"`
	HybridEvidence      []string             `json:"hybrid_evidence,omitempty"`
	Interactive         *nativebroker.Report `json:"interactive,omitempty"`
	InteractiveEvidence []string             `json:"interactive_evidence,omitempty"`
	NativeOutcome       string               `json:"native_outcome,omitempty"`
	NativeEvidence      []string             `json:"native_evidence,omitempty"`
	Native              *nativebroker.Report `json:"native,omitempty"`
	Broker              *broker.Report       `json:"broker,omitempty"`
	OutcomeEvidence     string               `json:"outcome_evidence"`
	Input               json.RawMessage      `json:"input"`
	Expected            json.RawMessage      `json:"expected"`
	Actual              json.RawMessage      `json:"actual"`
	Match               bool                 `json:"match"`
	At                  time.Time            `json:"at"`
}
type Manager struct {
	mutation sync.Mutex
	Root     string
	Go       string
}

func hash(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
func (m *Manager) dir(id string) (string, error) {
	if !evidence.ValidID(id) {
		return "", errors.New("invalid version id")
	}
	return filepath.Join(m.Root, id), nil
}
func (m *Manager) Create(s Spec) (Version, error) {
	if err := CheckContracts(s); err != nil {
		return Version{}, err
	}
	if !evidence.ValidID(s.Name) || !evidence.ValidID(s.AccountID) {
		return Version{}, errors.New("invalid workflow name/account")
	}
	if s.Supersedes != "" {
		parent, err := m.Get(s.Supersedes)
		if err != nil || parent.Spec.AccountID != s.AccountID || parent.Spec.Name != s.Name {
			return Version{}, errors.New("superseded version must belong to the same account and workflow name")
		}
	}
	if s.Mode != "http" && s.Mode != "application-api" && s.Mode != "interactive" && s.Mode != "hybrid" {
		return Version{}, errors.New("execution mode unavailable: " + s.Mode)
	}
	if s.Mode == "application-api" && (!s.ReadOnly || s.RequiresAuth || s.Transport != "native" || len(s.AllowedOrigins) != 0) {
		return Version{}, errors.New("application-api requires read-only native transport without HTTP origins or auth handoff")
	}
	if s.Mode == "interactive" && (!s.ReadOnly || s.Transport != "cua" || len(s.AllowedOrigins) != 0) {
		return Version{}, errors.New("interactive requires read-only Cua transport without direct origins")
	}
	if s.Mode == "hybrid" && (!s.ReadOnly || s.Transport != "hybrid" || len(s.AllowedOrigins) != 0) {
		return Version{}, errors.New("hybrid requires read-only combined broker without direct origins")
	}
	if s.Mode != "hybrid" && s.Transport == "hybrid" {
		return Version{}, errors.New("hybrid transport requires hybrid mode")
	}
	if s.Mode != "interactive" && s.Transport == "cua" {
		return Version{}, errors.New("Cua transport requires interactive mode")
	}
	if s.Mode == "http" && s.Transport == "native" {
		return Version{}, errors.New("native transport requires application-api mode")
	}
	if !s.ReadOnly && (s.Transport != "broker" || len(s.Operations) != 1) {
		return Version{}, errors.New("write workflows require broker transport and exactly one operation")
	}
	if s.Transport != "" && s.Transport != "direct" && s.Transport != "broker" && s.Transport != "native" && s.Transport != "cua" && s.Transport != "hybrid" {
		return Version{}, errors.New("unknown transport")
	}
	if s.Transport == "broker" || s.Transport == "native" || s.Transport == "cua" || s.Transport == "hybrid" {
		if len(s.Operations) < 1 || len(s.Operations) > 32 {
			return Version{}, errors.New("broker transports require 1..32 operation ids")
		}
		seen := map[string]bool{}
		for _, id := range s.Operations {
			if !broker.ValidOperationID(id) || ((s.Transport == "native" || s.Transport == "cua" || s.Transport == "hybrid") && !nativebroker.ValidID(id)) || seen[id] {
				return Version{}, errors.New("invalid or duplicate operation id")
			}
			seen[id] = true
		}
	} else if len(s.Operations) > 0 {
		return Version{}, errors.New("operations require broker transport")
	}
	if len(s.Evidence) == 0 {
		return Version{}, errors.New("source must reference evidence")
	}
	if len(s.Source) > 256<<10 {
		return Version{}, errors.New("source too large")
	}
	if _, err := memoryBudget(s); err != nil {
		return Version{}, err
	}
	if _, err := cpuBudget(s); err != nil {
		return Version{}, err
	}
	for _, origin := range s.AllowedOrigins {
		u, e := url.Parse(origin)
		if e != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Path != "" {
			return Version{}, errors.New("origins must be exact http(s) scheme://host:port")
		}
	}
	if s.Mode == "http" && len(s.AllowedOrigins) == 0 {
		return Version{}, errors.New("allowed origins required")
	}
	ast, e := parser.ParseFile(token.NewFileSet(), "main.go", s.Source, parser.AllErrors)
	if e != nil {
		return Version{}, e
	}
	if ast.Name.Name != "main" {
		return Version{}, errors.New("source must be package main")
	}
	// Standard-library-only builds prevent downloading or executing dependency toolchains.
	allowed := map[string]bool{"bufio": true, "bytes": true, "context": true, "encoding/json": true, "encoding/base64": true, "errors": true, "fmt": true, "io": true, "net/http": true, "net": true, "net/url": true, "os": true, "strconv": true, "strings": true, "time": true, "sort": true, "math": true}
	for _, imp := range ast.Imports {
		p, _ := strconv.Unquote(imp.Path.Value)
		if !allowed[p] {
			return Version{}, fmt.Errorf("import %q is not admitted", p)
		}
	}
	id := evidence.ID()
	dir, _ := m.dir(id)
	if e = os.MkdirAll(dir, 0700); e != nil {
		return Version{}, e
	}
	if e = os.WriteFile(filepath.Join(dir, "main.go"), []byte(s.Source), 0600); e != nil {
		return Version{}, e
	}
	if e = os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module authored.local/workflow\n\ngo 1.25.0\n"), 0600); e != nil {
		return Version{}, e
	}
	v := Version{Spec: s, ID: id, Created: time.Now().UTC(), SourceSHA256: hash([]byte(s.Source))}
	return v, m.save(v)
}
func (m *Manager) save(v Version) error {
	dir, e := m.dir(v.ID)
	if e != nil {
		return e
	}
	b, e := json.MarshalIndent(v, "", "  ")
	if e != nil {
		return e
	}
	return storage.Write(filepath.Join(dir, "version.json"), b)
}
func (m *Manager) Get(id string) (Version, error) {
	var v Version
	dir, e := m.dir(id)
	if e != nil {
		return v, e
	}
	b, e := os.ReadFile(filepath.Join(dir, "version.json"))
	if e != nil {
		return v, e
	}
	// Do not let decoding normalize malformed legacy metadata before a later
	// build, validation, or seal can save the version back to disk.
	if e = jsonvalue.ValidateStringEncoding(b); e != nil {
		return v, fmt.Errorf("workflow version contains invalid JSON string encoding: %w", e)
	}
	e = json.Unmarshal(b, &v)
	if e == nil && v.ID != id {
		return v, errors.New("workflow version identity mismatch")
	}
	if e == nil {
		e = CheckContracts(v.Spec)
	}
	return v, e
}
func (m *Manager) Build(ctx context.Context, id string) (Version, error) {
	m.mutation.Lock()
	defer m.mutation.Unlock()
	v, e := m.Get(id)
	if e != nil {
		return v, e
	}
	if !v.SealedAt.IsZero() {
		return v, errors.New("released version is sealed; create a new version")
	}
	dir, _ := m.dir(id)
	src, e := os.ReadFile(filepath.Join(dir, "main.go"))
	if e != nil {
		return v, e
	}
	if hash(src) != v.SourceSHA256 {
		return v, errors.New("source integrity mismatch")
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	goBin, e := filepath.Abs(m.Go)
	if e != nil {
		return v, e
	}
	cmd := exec.CommandContext(ctx, goBin, "build", "-trimpath", "-o", "program", ".")
	cmd.Dir = dir
	cache, _ := filepath.Abs(filepath.Join(m.Root, "build-cache"))
	cmd.Env = []string{"PATH=" + filepath.Dir(goBin), "HOME=" + dir, "GOCACHE=" + cache, "CGO_ENABLED=0", "GOTOOLCHAIN=local", "GOPROXY=off", "GOSUMDB=off", "GOFLAGS=-mod=readonly"}
	out, e := cmd.CombinedOutput()
	if e != nil {
		return v, fmt.Errorf("build: %w: %.4000s", e, out)
	}
	b, e := os.ReadFile(filepath.Join(dir, "program"))
	if e != nil {
		return v, e
	}
	v.Built = true
	v.Validated = false
	v.Validation = nil // A new build must establish its own outcomes before release.
	v.ValidationKind = ""
	v.BinarySHA256 = hash(b)
	version, e := exec.CommandContext(ctx, goBin, "version").Output()
	if e != nil {
		return v, e
	}
	v.GoVersion = strings.TrimSpace(string(version))
	return v, m.save(v)
}

type Result struct {
	Execution           *Execution           `json:"execution,omitempty"`
	Hybrid              *nativebroker.Report `json:"hybrid,omitempty"`
	HybridEvidence      []string             `json:"hybrid_evidence,omitempty"`
	Interactive         *nativebroker.Report `json:"interactive,omitempty"`
	InteractiveEvidence []string             `json:"interactive_evidence,omitempty"`
	NativeEvidence      []string             `json:"native_evidence,omitempty"`
	Native              *nativebroker.Report `json:"native,omitempty"`
	Broker              *broker.Report       `json:"broker,omitempty"`
	Output              json.RawMessage      `json:"output"`
	DurationMS          int64                `json:"duration_ms"`
	Sandbox             string               `json:"sandbox"`
}
type limitedBuffer struct {
	buffer bytes.Buffer
	Max    int
}

// Do not embed bytes.Buffer: its promoted ReadFrom would bypass the cap.
func (b *limitedBuffer) Len() int       { return b.buffer.Len() }
func (b *limitedBuffer) Bytes() []byte  { return b.buffer.Bytes() }
func (b *limitedBuffer) String() string { return b.buffer.String() }
func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.Len()+len(p) > b.Max {
		return 0, errors.New("output exceeds limit")
	}
	return b.buffer.Write(p)
}
func (m *Manager) Run(ctx context.Context, id string, input json.RawMessage, validation bool) (Result, error) {
	return m.RunSession(ctx, id, input, validation, "")
}
func (m *Manager) RunSession(ctx context.Context, id string, input json.RawMessage, validation bool, session string) (Result, error) {
	return m.RunAuthorized(ctx, id, input, validation, session, nil)
}
func (m *Manager) RunAuthorized(ctx context.Context, id string, input json.RawMessage, validation bool, session string, rules []broker.Rule) (Result, error) {
	return m.RunApproved(ctx, id, input, validation, session, rules, nil)
}
func (m *Manager) RunApproved(ctx context.Context, id string, input json.RawMessage, validation bool, session string, rules []broker.Rule, grant *broker.Grant) (Result, error) {
	return m.run(ctx, id, input, validation, session, rules, grant, nil)
}

// RunApplication receives host-resolved operations, never executable commands
// or device identities selected by saved source. Product admission is separate.
func (m *Manager) RunApplication(ctx context.Context, id string, input json.RawMessage, validation bool, ops []nativebroker.Operation) (Result, error) {
	v, err := m.Get(id)
	if err != nil {
		return Result{}, err
	}
	if v.Spec.Mode != "application-api" {
		return Result{}, errors.New("application mode required")
	}
	return m.run(ctx, id, input, validation, "", nil, nil, ops)
}

// RunInteractive receives only host-admitted Cua operations; product admission
// and independent outcome validation remain the coordinator's responsibility.
func (m *Manager) RunInteractive(ctx context.Context, id string, input json.RawMessage, validation bool, ops []nativebroker.Operation) (Result, error) {
	v, err := m.Get(id)
	if err != nil {
		return Result{}, err
	}
	if v.Spec.Mode != "interactive" {
		return Result{}, errors.New("interactive mode required")
	}
	return m.run(ctx, id, input, validation, "", nil, nil, ops)
}

// RunHybrid admits only host-resolved combined operations. No cookie or direct
// HTTP broker capability is delivered to the saved process.
func (m *Manager) RunHybrid(ctx context.Context, id string, input json.RawMessage, validation bool, ops []nativebroker.Operation) (Result, error) {
	v, err := m.Get(id)
	if err != nil {
		return Result{}, err
	}
	if v.Spec.Mode != "hybrid" {
		return Result{}, errors.New("hybrid mode required")
	}
	return m.run(ctx, id, input, validation, "", nil, nil, ops)
}
func (m *Manager) run(ctx context.Context, id string, input json.RawMessage, validation bool, session string, rules []broker.Rule, grant *broker.Grant, native []nativebroker.Operation) (Result, error) {
	v, e := m.Get(id)
	if e != nil {
		return Result{}, e
	}
	if v.Spec.Mode == "application-api" || v.Spec.Mode == "interactive" || v.Spec.Mode == "hybrid" {
		if (v.Spec.Mode == "application-api" && v.Spec.Transport != "native" || v.Spec.Mode == "interactive" && v.Spec.Transport != "cua" || v.Spec.Mode == "hybrid" && v.Spec.Transport != "hybrid") || !v.Spec.ReadOnly || (v.Spec.Mode == "application-api" && v.Spec.RequiresAuth) || len(v.Spec.AllowedOrigins) != 0 || len(native) != len(v.Spec.Operations) || len(native) == 0 || session != "" || len(rules) > 0 || grant != nil {
			return Result{}, errors.New("operation runtime authority unavailable")
		}
		for _, op := range native {
			if !has(v.Spec.Operations, op.ID) {
				return Result{}, errors.New("host operation outside saved contract")
			}
		}
	} else if v.Spec.Mode != "http" || len(native) > 0 {
		return Result{}, errors.New("execution mode authority mismatch")
	}
	if v.Spec.RequiresAuth && v.Spec.Mode != "interactive" && v.Spec.Mode != "hybrid" && session == "" {
		return Result{}, errors.New("needs-sign-in: authenticated workflow requires validated session handoff")
	}
	if !v.Built || !validation && !v.Validated {
		return Result{}, errors.New("workflow requires build and validation")
	}
	if err := ValidateInput(v.Spec, input); err != nil {
		return Result{}, err
	}
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		return Result{}, errors.New("OS execution sandbox not yet implemented on " + runtime.GOOS)
	}
	if runtime.GOOS == "linux" && (v.Spec.Transport == "" || v.Spec.Transport == "direct") {
		return Result{}, errors.New("Linux execution requires a declared operation broker; direct networking is unavailable")
	}
	dir, _ := m.dir(id)
	binary, _ := filepath.Abs(filepath.Join(dir, "program"))
	binary, e = filepath.EvalSymlinks(binary)
	if e != nil {
		return Result{}, e
	}
	b, e := os.ReadFile(binary)
	if e != nil {
		return Result{}, e
	}
	if hash(b) != v.BinarySHA256 {
		return Result{}, errors.New("binary integrity mismatch")
	}
	memory, e := memoryBudget(v.Spec)
	if e != nil {
		return Result{}, e
	}
	cpu, e := cpuBudget(v.Spec)
	if e != nil {
		return Result{}, e
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(v.Spec.TimeoutSeconds)*time.Second)
	defer cancel()
	var gate *broker.Server
	var nativeGate *nativebroker.Server
	networkOrigins := v.Spec.AllowedOrigins
	if v.Spec.Transport == "broker" {
		if len(rules) != len(v.Spec.Operations) {
			return Result{}, errors.New("broker authority must be supplied for every declared operation")
		}
		for _, rule := range rules {
			if v.Spec.ReadOnly != (rule.Write == nil) || !has(v.Spec.Operations, rule.ID) || !has(v.Spec.AllowedOrigins, broker.Origin(rule.URL)) {
				return Result{}, errors.New("broker rule is outside saved workflow contract")
			}
		}
		var material struct {
			Cookies []broker.Cookie `json:"cookies"`
			Bearer  string          `json:"bearer"`
			Expires time.Time       `json:"expires"`
			Cookie  string          `json:"cookie"`
			Origin  string          `json:"origin"`
		}
		if session != "" {
			if err := json.Unmarshal([]byte(session), &material); err != nil {
				return Result{}, err
			}
		}
		gate, e = broker.Start(ctx, broker.Options{UnixSocket: runtime.GOOS == "linux", Cookies: material.Cookies, CredentialExpires: material.Expires, Bearer: material.Bearer, Grant: grant, Rules: rules, Cookie: material.Cookie, CredentialOrigin: material.Origin})
		if e != nil {
			return Result{}, e
		}
		defer gate.Close()
		networkOrigins = []string{gate.URL}
	}
	if v.Spec.Mode == "application-api" || v.Spec.Mode == "interactive" || v.Spec.Mode == "hybrid" {
		if runtime.GOOS == "linux" {
			nativeGate, e = nativebroker.StartUnix(ctx, native)
		} else {
			nativeGate, e = nativebroker.Start(ctx, native)
		}
		if e != nil {
			return Result{}, e
		}
		defer nativeGate.Close()
		networkOrigins = []string{nativeGate.URL}
	}
	environment := []string{}
	if nativeGate != nil {
		if v.Spec.Mode == "hybrid" {
			environment = append(environment, "WORKFLOW_HYBRID_URL="+nativeGate.URL, "WORKFLOW_HYBRID_TOKEN="+nativeGate.Token)
		} else if v.Spec.Mode == "interactive" {
			environment = append(environment, "WORKFLOW_INTERACTIVE_URL="+nativeGate.URL, "WORKFLOW_INTERACTIVE_TOKEN="+nativeGate.Token)
		} else {
			environment = append(environment, "WORKFLOW_NATIVE_URL="+nativeGate.URL, "WORKFLOW_NATIVE_TOKEN="+nativeGate.Token)
		}
	} else if gate != nil {
		environment = append(environment, "WORKFLOW_BROKER_URL="+gate.URL, "WORKFLOW_BROKER_TOKEN="+gate.Token)
	} else if session != "" {
		var material struct {
			Bearer string `json:"bearer"`
		}
		if json.Unmarshal([]byte(session), &material) != nil || material.Bearer != "" {
			return Result{}, errors.New("bearer credentials require host broker transport")
		}
		environment = append(environment, "WORKFLOW_SESSION_JSON="+session)
	}
	socket := ""
	if gate != nil {
		socket = gate.Socket
	}
	if nativeGate != nil {
		socket = nativeGate.Socket
	}
	if socket != "" {
		environment = append(environment, "WORKFLOW_BROKER_SOCKET=/run/workflow.sock")
	}
	start := time.Now()
	execution, output, stderr, e := executeSaved(ctx, binary, dir, networkOrigins, environment, input, socket, cpu, v.Spec.TimeoutSeconds, memory)
	platform := "macOS Seatbelt"
	if runtime.GOOS == "linux" {
		platform = "Linux Bubblewrap namespaces and seccomp"
	}
	r := Result{Execution: &execution, Output: nil, DurationMS: time.Since(start).Milliseconds(), Sandbox: platform + "; exact declared authority; no subprocess or writable files"}
	clean := func(text string) string {
		text = scrubSession(text, session)
		if nativeGate != nil {
			text = strings.ReplaceAll(text, nativeGate.Token, "[REDACTED]")
		}
		if gate != nil {
			text = strings.ReplaceAll(text, gate.Token, "[REDACTED]")
		}
		return text
	}
	if gate != nil {
		gate.Close()
		report := gate.Report()
		r.Broker = &report
		r.Sandbox = platform + "; broker-only network; fixed declared HTTP operations; credentials withheld from process"
		if report.NeedsSignIn {
			return r, errors.New("needs-sign-in: authenticated HTTP operation returned 401")
		}
		if v.ValidationKind == "projected_json" {
			if err := checkProjectedBrokerReport(v.Spec, &report); err != nil {
				return r, err
			}
		}
		if v.ValidationKind == "repeated_capture" {
			if err := checkRepeatedBrokerReport(v.Spec, &report); err != nil {
				return r, err
			}
		}
	}
	if nativeGate != nil {
		nativeGate.Close()
		report := nativeGate.Report()
		if v.Spec.Mode == "hybrid" {
			r.Hybrid = &report
		} else if v.Spec.Mode == "interactive" {
			r.Interactive = &report
		} else {
			r.Native = &report
		}
		r.Sandbox = platform + "; native-operation broker only; no direct device, filesystem or subprocess authority"
		if v.Spec.Mode == "interactive" {
			r.Sandbox = platform + "; Cua-operation broker only; host-declared page/control authority; no direct browser or product API capability"
		}
		if v.Spec.Mode == "hybrid" {
			r.Sandbox = platform + "; combined Cua and fixed read-only HTTP broker; credentials and direct networking withheld"
			ui, httpCall := false, false
			for _, event := range report.Events {
				if event.State == "completed" {
					if strings.HasPrefix(event.Operation, "browser.") {
						ui = true
					} else {
						httpCall = true
					}
				}
			}
			if !ui || !httpCall {
				return r, errors.New("hybrid requires successful Cua and HTTP operations")
			}
		}
		if report.Failed || len(report.Events) == 0 {
			return r, errors.New("host operation execution failed or no operation was invoked")
		}
	}
	if e != nil {
		return r, fmt.Errorf("workflow run: %w: %s", e, clean(stderr))
	}
	var value any
	dec := json.NewDecoder(bytes.NewReader(output))
	dec.UseNumber()
	if e = dec.Decode(&value); e != nil {
		return r, errors.New("workflow output must be JSON")
	}
	if e = dec.Decode(&value); e != io.EOF {
		return r, errors.New("workflow emitted more than one JSON value")
	}
	cleaned := json.RawMessage(clean(string(output)))
	if err := ValidateOutput(v.Spec, cleaned); err != nil {
		return r, err
	}
	r.Output = cleaned
	return r, nil
}
func (m *Manager) Validate(ctx context.Context, id string, cases []Validation) (Version, error) {
	return m.ValidateSession(ctx, id, cases, "")
}
func (m *Manager) ValidateSession(ctx context.Context, id string, cases []Validation, session string) (Version, error) {
	return m.ValidateAuthorized(ctx, id, cases, session, nil)
}
func (m *Manager) ValidateAuthorized(ctx context.Context, id string, cases []Validation, session string, rules []broker.Rule) (Version, error) {
	return m.validateAuthorized(ctx, id, cases, session, rules, "", nil)
}

// ValidateRepeatedAuthorized is a trusted coordinator entry point. Before
// calling it, the service must independently establish that every outcome is
// protected, belongs to the proper account/environment/target, is fresh and
// comes from a completed capture distinct from discovery and all other cases.
// The manager can check identifiers and input equality, not that provenance.
func (m *Manager) ValidateRepeatedAuthorized(ctx context.Context, id string, cases []Validation, session string, rules []broker.Rule) (Version, error) {
	return m.validateAuthorized(ctx, id, cases, session, rules, "repeated_capture", nil)
}

// ValidateProjectedAuthorized is a coordinator-only entry point. The caller
// must first verify protected projected outcomes, page and input bindings, and
// the immutable policy hash. bind must narrow broker query authority to this
// case's input; it must never widen the original declared rule.
func (m *Manager) ValidateProjectedAuthorized(ctx context.Context, id string, cases []Validation, rules []broker.Rule, bind func(json.RawMessage, []broker.Rule) ([]broker.Rule, error)) (Version, error) {
	if bind == nil {
		return Version{}, errors.New("projected validation requires a trusted query binder")
	}
	return m.validateAuthorized(ctx, id, cases, "", rules, "projected_json", bind)
}

func (m *Manager) validateAuthorized(ctx context.Context, id string, cases []Validation, session string, rules []broker.Rule, mode string, bind func(json.RawMessage, []broker.Rule) ([]broker.Rule, error)) (Version, error) {
	m.mutation.Lock()
	defer m.mutation.Unlock()
	v, e := m.Get(id)
	if e != nil {
		return v, e
	}
	if !v.SealedAt.IsZero() {
		return v, errors.New("released version is sealed; create a new version")
	}
	if !v.Spec.ReadOnly {
		return v, errors.New("write validation requires individually approved service jobs")
	}
	if len(cases) < 2 || len(cases) > 20 {
		return v, errors.New("validation requires 2..20 cases")
	}
	if mode == "repeated_capture" {
		if session != "" {
			return v, errors.New("repeated capture validation does not accept session credentials")
		}
		if err := validateRepeatedCaptureInputs(v.Spec, cases); err != nil {
			return v, err
		}
	}
	if mode == "projected_json" {
		if err := validateProjectedInputs(v.Spec, cases); err != nil {
			return v, err
		}
		if len(rules) != 1 || rules[0].ID != v.Spec.Operations[0] || rules[0].Method != "GET" || rules[0].Auth || !rules[0].ReadOnly || rules[0].MaxCalls != 1 || rules[0].Write != nil {
			return v, errors.New("projected validation requires one fixed unauthenticated GET rule")
		}
	}
	for _, test := range cases {
		if err := ValidateInput(v.Spec, test.Input); err != nil {
			return v, err
		}
		if err := ValidateOutput(v.Spec, test.Expected); err != nil {
			return v, err
		}
	}
	seen := map[string]bool{}
	all := true
	for i := range cases {
		if !json.Valid(cases[i].Expected) {
			return v, errors.New("invalid expected JSON")
		}
		key, err := jsonvalue.Canonical(cases[i].Input)
		if err != nil {
			return v, err
		}
		if mode != "repeated_capture" && seen[string(key)] {
			return v, errors.New("validation inputs must differ")
		}
		seen[string(key)] = true
		caseRules := rules
		if mode == "projected_json" {
			// Copy before handing the rule to the binder so its narrowing cannot
			// accidentally mutate the caller's immutable environment policy.
			encoded, e := json.Marshal(rules)
			if e != nil {
				return v, e
			}
			var copied []broker.Rule
			if e = json.Unmarshal(encoded, &copied); e != nil {
				return v, e
			}
			caseRules, err = bind(cases[i].Input, copied)
			if err != nil {
				return v, err
			}
			if len(caseRules) != 1 {
				return v, errors.New("projected binder changed fixed broker authority")
			}
			original, fixed := rules[0], caseRules[0]
			original.Query = nil
			fixed.Query = nil
			if !reflect.DeepEqual(original, fixed) {
				return v, errors.New("projected binder changed fixed broker authority")
			}
			if len(caseRules[0].Query) != len(rules[0].Query) {
				return v, errors.New("projected binder changed query authority")
			}
			for key, old := range rules[0].Query {
				updated, ok := caseRules[0].Query[key]
				if !ok || updated.MaxBytes < 1 || updated.MaxBytes > old.MaxBytes || old.Required && !updated.Required || old.Pattern != "" && updated.Pattern == "" {
					return v, errors.New("projected binder widened query authority")
				}
			}
		}
		r, err := m.RunAuthorized(ctx, id, cases[i].Input, true, session, caseRules)
		if err != nil {
			return v, err
		}
		if mode == "projected_json" {
			if err := checkProjectedBrokerReport(v.Spec, r.Broker); err != nil {
				return v, err
			}
		}
		if mode == "repeated_capture" {
			if err := checkRepeatedBrokerReport(v.Spec, r.Broker); err != nil {
				return v, err
			}
		}
		cases[i].Hybrid = nil
		cases[i].HybridEvidence = nil
		cases[i].Interactive = nil
		cases[i].InteractiveEvidence = nil
		cases[i].NativeOutcome = ""
		cases[i].NativeEvidence = nil
		cases[i].Native = nil // HTTP validation cannot accept caller-supplied native audit claims.
		cases[i].Broker = r.Broker
		cases[i].Execution = r.Execution
		cases[i].Actual = r.Output
		cases[i].Match = jsonvalue.Equal(r.Output, cases[i].Expected)
		cases[i].At = time.Now().UTC()
		all = all && cases[i].Match
	}
	v.Validation = cases
	v.Validated = all
	v.ValidationKind = ""
	if mode != "" {
		v.ValidationKind = mode
	}
	return v, m.save(v)
}

// validateRepeatedCaptureInputs checks only the structural contract. The
// service performs provenance and outcome checks before invoking the manager.
func validateRepeatedCaptureInputs(spec Spec, cases []Validation) error {
	if spec.Mode != "http" || spec.Transport != "broker" || !spec.ReadOnly || spec.RequiresAuth {
		return errors.New("repeated capture validation requires unauthenticated read-only HTTP broker mode")
	}
	if len(cases) < 2 || len(cases) > 20 {
		return errors.New("repeated capture validation requires 2..20 cases")
	}
	var first string
	seen := map[string]bool{}
	for i, c := range cases {
		input, err := jsonvalue.Canonical(c.Input)
		if err != nil {
			return errors.New("invalid repeated validation input")
		}
		if i == 0 {
			first = string(input)
		} else if string(input) != first {
			return errors.New("repeated capture inputs must be identical")
		}
		run, event, ok := strings.Cut(c.OutcomeEvidence, "/")
		if !ok || !evidence.ValidID(run) || !evidence.ValidID(event) || seen[run] {
			return errors.New("repeated validation requires distinct capture evidence references")
		}
		for _, discovery := range spec.Evidence {
			discoveryRun, _, ok := strings.Cut(discovery, "/")
			if ok && discoveryRun == run {
				return errors.New("validation capture must differ from discovery")
			}
		}
		seen[run] = true
	}
	return nil
}

// Strip known handoff cookies from stdout/stderr before storing or returning them.
// Runtime authority is still limited to the configured controlled origin.
func scrubSession(text, session string) string {
	var material struct {
		Cookies []broker.Cookie `json:"cookies"`
		Cookie  string          `json:"cookie"`
		Bearer  string          `json:"bearer"`
	}
	if json.Unmarshal([]byte(session), &material) != nil {
		return text
	}
	text = broker.ScrubBearer(text, material.Bearer)
	text = broker.ScrubCookies(text, material.Cookies)
	secrets := []string{material.Cookie}
	for _, pair := range strings.Split(material.Cookie, ";") {
		if _, value, ok := strings.Cut(strings.TrimSpace(pair), "="); ok {
			secrets = append(secrets, value)
		}
	}
	for _, secret := range secrets {
		if secret != "" {
			quoted, _ := json.Marshal(secret)
			text = strings.ReplaceAll(text, string(quoted[1:len(quoted)-1]), "[REDACTED]")
			text = strings.ReplaceAll(text, secret, "[REDACTED]")
		}
	}
	return text
}

// ProtectedRuns conservatively pins provenance for every saved version, including
// drafts and validation outcomes. Corrupt version metadata fails retention closed.
func (m *Manager) ProtectedRuns(account string) (map[string]bool, error) {
	runs := map[string]bool{}
	entries, e := os.ReadDir(m.Root)
	if os.IsNotExist(e) {
		return runs, nil
	}
	if e != nil {
		return nil, e
	}
	for _, entry := range entries {
		if !entry.IsDir() || entry.Name() == "build-cache" {
			continue
		}
		v, e := m.Get(entry.Name())
		if e != nil {
			return nil, e
		}
		if v.Spec.AccountID != account {
			continue
		}
		refs := append([]string(nil), v.Spec.Evidence...)
		for _, validation := range v.Validation {
			refs = append(refs, validation.OutcomeEvidence)
			refs = append(refs, validation.NativeEvidence...)
			refs = append(refs, validation.InteractiveEvidence...)
			refs = append(refs, validation.HybridEvidence...)
		}
		for _, ref := range refs {
			run, _, ok := strings.Cut(ref, "/")
			if ok && evidence.ValidID(run) {
				runs[run] = true
			}
		}
	}
	return runs, nil
}
func has(values []string, value string) bool {
	for _, v := range values {
		if v == value {
			return true
		}
	}
	return false
}

// List returns bounded metadata candidates in identifier order. The service
// projects summaries before exposure; source and input/output are never in lists.
func (m *Manager) List(account, after string, limit int) ([]Version, string, error) {
	entries, err := os.ReadDir(m.Root)
	if os.IsNotExist(err) {
		return []Version{}, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	out := []Version{}
	for _, entry := range entries {
		if !entry.IsDir() || !evidence.ValidID(entry.Name()) || entry.Name() <= after || entry.Name() == "build-cache" {
			continue
		}
		v, err := m.Get(entry.Name())
		if err != nil {
			return nil, "", err
		}
		if v.Spec.AccountID != account {
			continue
		}
		if len(out) == limit {
			return out, out[len(out)-1].ID, nil
		}
		out = append(out, v)
	}
	return out, "", nil
}

// RecordValidation stores a trusted coordinator's outcome comparison. The
// caller must establish execution authority and independent platform evidence;
// this storage method does not observe the platform or grant authority.
func (m *Manager) RecordValidation(id string, c Validation) (Version, error) {
	m.mutation.Lock()
	defer m.mutation.Unlock()
	v, err := m.Get(id)
	if err != nil {
		return v, err
	}
	if !v.SealedAt.IsZero() {
		return v, errors.New("released version is sealed; create a new version")
	}
	if v.Spec.Mode != "hybrid" {
		c.Hybrid = nil
		c.HybridEvidence = nil
	}
	if v.Spec.Mode != "interactive" {
		c.Interactive = nil
		c.InteractiveEvidence = nil
	}
	if v.Spec.Mode != "application-api" {
		c.NativeOutcome = ""
		c.NativeEvidence = nil
		c.Native = nil
	}
	if err := ValidateInput(v.Spec, c.Input); err != nil {
		return v, err
	}
	if c.Match {
		if err := ValidateOutput(v.Spec, c.Expected); err != nil {
			return v, err
		}
		if err := ValidateOutput(v.Spec, c.Actual); err != nil {
			return v, err
		}
	}
	key := canonical(c.Input)
	if key == "" {
		return v, errors.New("invalid validation input")
	}
	if c.Match && !jsonvalue.Equal(c.Expected, c.Actual) {
		return v, errors.New("validation outputs differ")
	}
	cases := []Validation{}
	if v.ValidationKind == "" {
		for _, old := range v.Validation {
			if canonical(old.Input) != key {
				cases = append(cases, old)
			}
		}
	}
	cases = append(cases, c)
	if len(cases) > 20 {
		cases = cases[len(cases)-20:]
	}
	v.Validation = cases
	v.ValidationKind = ""
	v.Validated = len(cases) >= 2
	for _, test := range cases {
		v.Validated = v.Validated && test.Match
	}
	return v, m.save(v)
}
func canonical(raw json.RawMessage) string {
	b, err := jsonvalue.Canonical(raw)
	if err != nil {
		return ""
	}
	return string(b)
}
