package service

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/jsonvalue"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/nativebroker"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/spaces"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

type DBusPolicy struct {
	Operation string            `json:"operation"`
	Argument  string            `json:"argument"`
	Method    spaces.DBusMethod `json:"method"`
	Outcome   struct {
		Name string `json:"name"`
		Role string `json:"role"`
	} `json:"outcome"`
}

func validateDBusPolicy(env Environment) error {
	p := env.DBusPolicy
	if p == nil {
		return nil
	}
	if env.Kind != "linux-space" || env.Space == nil || !env.LinuxDBus || !nativebroker.ValidID(p.Operation) || !desktopFieldKey.MatchString(p.Argument) || len(env.NativeOperations) != 1 || env.NativeOperations[0] != p.Operation || strings.TrimSpace(p.Outcome.Name) == "" || len(p.Outcome.Name) > 512 || strings.TrimSpace(p.Outcome.Role) == "" || len(p.Outcome.Role) > 64 || strings.ContainsRune(p.Outcome.Name+p.Outcome.Role, 0) {
		return errors.New("dbus_policy requires Linux D-Bus capture, one matching native operation, argument key and exact outcome name/role")
	}
	return p.Method.Validate()
}
func dbusPolicyHash(env Environment) string {
	raw, _ := json.Marshal(struct {
		Environment string
		Space       *spaces.Target
		Policy      *DBusPolicy
	}{env.ID, env.Space, env.DBusPolicy})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
func authorizeDBus(a Account, env Environment, principal string, spec workflow.Spec) error {
	if env.DBusPolicy == nil || validateDBusPolicy(env) != nil || spec.Mode != "application-api" || spec.Transport != "native" || !spec.ReadOnly || spec.RequiresAuth || a.ExpectedIdentity != "" || len(spec.AllowedOrigins) != 0 || len(spec.Operations) != 1 || spec.Operations[0] != env.DBusPolicy.Operation || spec.NativePolicySHA256 != dbusPolicyHash(env) {
		return errors.New("unsupported Linux D-Bus contract or immutable policy binding")
	}
	if principal != "owner" && (!contains(a.Principals, principal) || !contains(a.NativeOperations[principal], env.DBusPolicy.Operation)) {
		return errors.New("D-Bus operation not granted")
	}
	return nil
}
func canonicalDBusJSON(raw []byte) ([]byte, error) {
	v, err := jsonvalue.Decode(raw)
	if err != nil {
		return nil, err
	}
	return json.Marshal(v)
}
func sameDBusJSON(a, b []byte) bool { return equalJSON(a, b) }
func projectDBusOutcome(p DBusPolicy, raw []byte) (json.RawMessage, error) {
	var tree spaces.Snapshot
	if json.Unmarshal(raw, &tree) != nil {
		return nil, errors.New("invalid native UI")
	}
	projected, err := projectDesktop(DesktopPolicy{Fields: []DesktopField{{Key: "json", Name: p.Outcome.Name, Role: p.Outcome.Role}}, MaxCalls: 1}, tree, []string{"json"})
	if err != nil {
		return nil, err
	}
	var values map[string]string
	json.Unmarshal(projected, &values)
	result := bytes.TrimSpace([]byte(values["json"]))
	if len(result) < 2 || (result[0] != '{' && result[0] != '[') {
		return nil, errors.New("native UI outcome must contain a JSON object or array")
	}
	canonical, err := canonicalDBusJSON(result)
	return canonical, err
}
func (s *Service) dbusDiscovery(a Account, env Environment, spec workflow.Spec) error {
	p := env.DBusPolicy
	for _, ref := range spec.Evidence {
		run, id, ok := strings.Cut(ref, "/")
		if !ok {
			continue
		}
		ev, found := s.findEvent(a.ID, run, id)
		if !found || ev.Kind != "linux.dbus.message" || ev.EnvironmentID != env.ID {
			continue
		}
		record, err := s.captureRecord(a.ID, run)
		if err != nil || record.State != "completed" || record.cleanupUnresolved() {
			continue
		}
		raw, err := s.Evidence.Raw(a.ID, run, ev.Artifact)
		if err != nil {
			continue
		}
		var call struct {
			Type        string `json:"type"`
			Destination string `json:"destination"`
			Path        string `json:"path"`
			Interface   string `json:"interface"`
			Member      string `json:"member"`
			Payload     struct {
				Type string            `json:"type"`
				Data []json.RawMessage `json:"data"`
			} `json:"payload"`
		}
		if json.Unmarshal(raw, &call) != nil || call.Type != "method_call" || call.Destination != p.Method.BusName || call.Path != p.Method.ObjectPath || call.Interface != p.Method.Interface || call.Member != p.Method.Member || call.Payload.Type != "s" || len(call.Payload.Data) != 1 {
			continue
		}
		var value string
		if json.Unmarshal(call.Payload.Data[0], &value) == nil {
			return nil
		}
	}
	return errors.New("completed same-environment protected D-Bus call matching configured method required")
}

// Completed UI observations permit different inputs in a fresh discovery pass.
// They are not treated as the application's current state: execution must still
// match their independently captured values and the same process epoch.
func (s *Service) storedDBusOutcome(a Account, env Environment, ref string, created time.Time) (json.RawMessage, spaces.Binding, error) {
	bad := errors.New("fresh completed protected Linux JSON outcome required")
	var binding spaces.Binding
	run, id, ok := strings.Cut(ref, "/")
	if !ok {
		return nil, binding, bad
	}
	record, err := s.captureRecord(a.ID, run)
	if err != nil || record.EnvironmentID != env.ID || record.State != "completed" || record.cleanupUnresolved() || record.Started.Before(created) {
		return nil, binding, bad
	}
	end, found := s.findEvent(a.ID, run, id)
	if !found || end.Kind != "action.end" || end.EnvironmentID != env.ID || end.Data["tool"] != "desktop_snapshot" || end.Data["succeeded"] != true || end.Received.Before(record.Started) || end.Received.After(record.Ended) || time.Since(end.Received) < 0 || time.Since(end.Received) > 15*time.Minute {
		return nil, binding, bad
	}
	starts, readErr := s.Evidence.Search(a.ID, evidence.Query{RunID: run, Kind: "capture.start", Limit: 2})
	if readErr != nil || len(starts) != 1 || decode(starts[0].Data["binding"], &binding) != nil || binding.Space != env.Space.Name || binding.WindowTitle != env.Space.WindowTitle || binding.WindowID != end.TargetID || binding.BootID != end.SessionID || binding.ProcessID != end.ProcessID || record.ProcessID != binding.ProcessID || binding.ProcessStart == "" {
		return nil, binding, bad
	}
	var refs []string
	if decode(end.Data["artifacts"], &refs) != nil || len(refs) != 1 {
		return nil, binding, bad
	}
	artifactRun, artifactID, ok := strings.Cut(refs[0], "/")
	if !ok || artifactRun != run {
		return nil, binding, bad
	}
	artifact, found := s.findEvent(a.ID, run, artifactID)
	if !found || artifact.Kind != "desktop.ui" || artifact.EnvironmentID != env.ID || artifact.TargetID != binding.WindowID || artifact.SessionID != binding.BootID || artifact.ProcessID != binding.ProcessID || artifact.Sequence >= end.Sequence || len(artifact.Links) != 1 || len(end.Links) != 1 || artifact.Links[0].ActionID == "" || artifact.Links[0].ActionID != end.Links[0].ActionID {
		return nil, binding, bad
	}
	raw, err := s.Evidence.Raw(a.ID, run, artifact.Artifact)
	if err != nil || len(raw) > 2<<20 {
		return nil, binding, bad
	}
	var tree spaces.Snapshot
	if json.Unmarshal(raw, &tree) != nil || tree.ID == "" || tree.ID != stringArg(end.Data, "snapshot_id") {
		return nil, binding, bad
	}
	result, err := projectDBusOutcome(*env.DBusPolicy, raw)
	return result, binding, err
}
