package service

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/appleevents"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/cua"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/nativebroker"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

// The owner declares business effects; transport checks do not prove that an
// arbitrary application's implementation is read-only.
type AppleEventPolicy struct {
	Operation       string             `json:"operation"`
	Argument        string             `json:"argument"`
	Method          appleevents.Method `json:"method"`
	Outcome         MacSelector        `json:"outcome"`
	OutcomeArgument string             `json:"outcome_argument"`
}

func validateAppleEventPolicy(env Environment) error {
	p := env.AppleEventPolicy
	if p == nil {
		return nil
	}
	if env.Kind != "macos-native" || env.MacOS == nil || env.MacWorkflowPolicy != nil || !nativebroker.ValidID(p.Operation) || !desktopFieldKey.MatchString(p.Argument) || !desktopFieldKey.MatchString(p.OutcomeArgument) || len(env.NativeOperations) != 1 || env.NativeOperations[0] != p.Operation || strings.TrimSpace(p.Outcome.Name) == "" || len(p.Outcome.Name) > 512 || strings.TrimSpace(p.Outcome.Role) == "" || len(p.Outcome.Role) > 64 || strings.ContainsRune(p.Outcome.Name+p.Outcome.Role, 0) || p.Method.MaxReplyBytes > 65536 {
		return errors.New("appleevent_policy requires macos-native, one matching native operation, exact JSON outcome/argument echo, reply <=65536 bytes and no UI workflow policy")
	}
	return p.Method.Validate()
}
func appleEventPolicyHash(env Environment) string {
	raw, _ := json.Marshal(struct {
		Environment string
		Target      *cua.NativeTarget
		Policy      *AppleEventPolicy
	}{env.ID, env.MacOS, env.AppleEventPolicy})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
func authorizeAppleEvent(a Account, env Environment, principal string, spec workflow.Spec) error {
	p := env.AppleEventPolicy
	if p == nil || validateAppleEventPolicy(env) != nil || spec.Mode != "application-api" || spec.Transport != "native" || !spec.ReadOnly || spec.RequiresAuth || a.ExpectedIdentity != "" || len(spec.AllowedOrigins) != 0 || len(spec.Operations) != 1 || spec.Operations[0] != p.Operation || spec.NativePolicySHA256 != appleEventPolicyHash(env) {
		return errors.New("unsupported Apple Event workflow or immutable policy binding")
	}
	if principal != "owner" && (!contains(a.Principals, principal) || !contains(a.NativeOperations[principal], p.Operation)) {
		return errors.New("Apple Event operation not granted")
	}
	return nil
}
func macOutcomePolicy(env Environment) MacWorkflowPolicy {
	if p := env.AppleEventPolicy; p != nil {
		return MacWorkflowPolicy{Outcome: p.Outcome, OutcomeArgument: p.OutcomeArgument}
	}
	if env.MacWorkflowPolicy != nil {
		return *env.MacWorkflowPolicy
	}
	return MacWorkflowPolicy{}
}

// Admission requires both independently observed UI and a host-issued API reply
// matching that UI in a completed discovery capture. A declaration alone is not
// evidence of availability, account identity or UI-to-API causality.
func (s *Service) appleEventDiscovery(a Account, env Environment, spec workflow.Spec) error {
	for _, uiRef := range spec.Evidence {
		outcome, binding, e := s.storedMacWorkflowOutcome(a, env, uiRef, time.Time{})
		if e != nil {
			continue
		}
		run, _, _ := strings.Cut(uiRef, "/")
		for _, ref := range spec.Evidence {
			r, id, ok := strings.Cut(ref, "/")
			if !ok || r != run {
				continue
			}
			event, found := s.findEvent(a.ID, run, id)
			if !found || event.Kind != "macos.appleevent.operation" || event.EnvironmentID != env.ID || event.ProcessID != binding.PID || event.TargetID != strconv.Itoa(binding.WindowID) || event.TargetType != "macos-window" || event.Data["policy_sha256"] != appleEventPolicyHash(env) || event.Data["succeeded"] != true {
				continue
			}
			raw, e := s.Evidence.Raw(a.ID, run, event.Artifact)
			if e != nil {
				continue
			}
			var observed appleEventAudit
			if json.Unmarshal(raw, &observed) != nil || observed.Receipt.Target != (appleevents.Target{PID: binding.PID, ProcessIdentity: binding.ProcessIdentity, BundleID: binding.BundleID}) || !observed.Receipt.WorkerClosed || observed.Receipt.WorkerPID <= 1 || !observed.Receipt.PermissionChecked || observed.Receipt.PermissionStatus != 0 || observed.Receipt.Status != 0 || observed.Receipt.ApplicationError != 0 || !observed.Receipt.Dispatched || !observed.Receipt.ReplyVerified || observed.Receipt.DispatchUncertain || observed.Receipt.EventClass != env.AppleEventPolicy.Method.EventClass || observed.Receipt.EventID != env.AppleEventPolicy.Method.EventID {
				continue
			}
			value, parseErr := parseDBusArgument(env.AppleEventPolicy.Argument, observed.Arguments)
			if parseErr == nil && macResultMatchesArgument(macOutcomePolicy(env), observed.Receipt.Result, value) && sameDBusJSON(outcome, observed.Receipt.Result) {
				return nil
			}
		}
	}
	return errors.New("completed same-capture protected macOS UI and matching declared Apple Event reply required")
}
