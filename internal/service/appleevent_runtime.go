package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/appleevents"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/nativebroker"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

type AppleWorker struct {
	PID      int    `json:"pid"`
	Identity string `json:"identity"`
	CallID   string `json:"call_id"`
	Closed   bool   `json:"closed"`
}
type appleEventAudit struct {
	Arguments json.RawMessage     `json:"arguments"`
	Receipt   appleevents.Receipt `json:"receipt"`
}

func (s *Service) recordAppleWorker(run string, w AppleWorker) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.state.Captures[run]
	if !ok || !activeCapture(r.State) || w.PID <= 1 || w.Identity == "" || w.CallID == "" {
		return errors.New("active capture and exact Apple Event worker required")
	}
	old := r.AppleWorker
	if w.Closed && (old == nil || old.PID != w.PID || old.Identity != w.Identity || old.CallID != w.CallID) || !w.Closed && old != nil && !old.Closed {
		return errors.New("Apple Event worker checkpoint transition refused")
	}
	r.AppleWorker = &w
	staged := s.state
	staged.Captures = maps.Clone(s.state.Captures)
	staged.Captures[run] = r
	_, err := s.commitStateLocked(staged)
	return err
}
func verifyAppleWorkerClosed(w *AppleWorker) error {
	if w == nil || w.Closed {
		return nil
	}
	if w.Identity == "" || w.PID <= 1 {
		return errors.New("Apple Event worker ownership unavailable")
	}
	identity, live, e := appleevents.WorkerIdentity(w.PID)
	if e != nil {
		return e
	}
	if live && identity == w.Identity {
		return errors.New("Apple Event worker remains live; cleanup not verified")
	}
	return nil
}
func (s *Service) appleEventOperation(a Account, env Environment, run, owner string, refs *[]string, last *json.RawMessage) nativebroker.Operation {
	p := env.AppleEventPolicy
	return nativebroker.Operation{ID: p.Operation, ReadOnly: true, MaxCalls: 1, Handle: func(ctx context.Context, args json.RawMessage) (json.RawMessage, error) {
		value, e := parseDBusArgument(p.Argument, args)
		if e != nil {
			return nil, e
		}
		if len(value) > p.Method.MaxInputBytes || !utf8.ValidString(value) || strings.ContainsRune(value, 0) {
			return nil, errors.New("Apple Event argument exceeds declared UTF-8 bound")
		}
		c, e := s.capture(a.ID, run)
		if e != nil {
			return nil, e
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.MacOS == nil || c.WorkflowOwner != owner || c.Scope.EnvironmentID != env.ID || c.TaskID != "" || c.AppleCalls >= 32 || c.AppleFailed {
			return nil, errors.New("unreserved, healthy macOS API capture with remaining call budget required")
		}
		active, cancel := context.WithCancel(ctx)
		stop := context.AfterFunc(c.ctx, cancel)
		defer func() { stop(); cancel() }()
		if e = active.Err(); e != nil {
			return nil, e
		}
		binary, e := os.Executable()
		if s.appleWorkerBinary != "" {
			binary = s.appleWorkerBinary
		}
		if e != nil {
			return nil, e
		}
		c.AppleCalls++
		callID := evidence.ID()
		binding := c.MacOS.Binding
		emit := func(kind string, data map[string]any, payload any) (string, error) {
			raw, e := json.Marshal(payload)
			if e != nil {
				return "", e
			}
			sum := sha256.Sum256(raw)
			data["bytes"] = len(raw)
			data["sha256"] = hex.EncodeToString(sum[:])
			data["operation"] = p.Operation
			data["policy_sha256"] = appleEventPolicyHash(env)
			data["call_id"] = callID
			ev, e := s.Evidence.Append(evidence.Event{RunID: run, AccountID: a.ID, EnvironmentID: env.ID, Kind: kind, ProcessID: binding.PID, TargetID: strconv.Itoa(binding.WindowID), SessionID: c.MacOS.Ownership.Session, TargetType: "macos-window", Clock: evidence.Clock{Source: "host-wall", Normalized: time.Now().UTC(), UncertaintyMS: -1, Basis: "host API receipt; no inferred UI-to-API causality"}, Data: data}, raw)
			if e != nil {
				c.Coverage.Dropped++
				return "", e
			}
			c.Coverage.Events++
			return run + "/" + ev.ID, nil
		}
		// Persist intent before starting a worker; an interrupted intent is never a
		// success or authorization to retry the application operation.
		_, e = emit("macos.appleevent.intent", map[string]any{"redaction": "arguments encrypted; intent is not dispatch proof"}, map[string]any{"arguments": args, "target": binding})
		if e != nil {
			c.AppleFailed = true
			return nil, e
		}
		var owned *AppleWorker
		supervisor := appleevents.Supervisor{Executable: binary, Started: func(pid int) error {
			identity, live, e := appleevents.WorkerIdentity(pid)
			if e != nil {
				return e
			}
			if !live {
				return errors.New("Apple Event worker exited before ownership checkpoint")
			}
			w := AppleWorker{PID: pid, Identity: identity, CallID: callID}
			if e = s.recordAppleWorker(run, w); e == nil {
				owned = &w
				if s.appleWorkerBoundary != nil {
					s.appleWorkerBoundary(run, "started")
				}
			}
			return e
		}}
		receipt, callErr := supervisor.Call(active, appleevents.Target{PID: binding.PID, ProcessIdentity: binding.ProcessIdentity, BundleID: binding.BundleID}, p.Method, value)
		if s.appleWorkerBoundary != nil {
			s.appleWorkerBoundary(run, "returned")
		}
		var closeErr error
		if owned != nil {
			if receipt.WorkerClosed {
				owned.Closed = true
				closeErr = s.recordAppleWorker(run, *owned)
			} else {
				closeErr = errors.New("Apple Event worker closure unverified")
			}
		}
		success := callErr == nil && closeErr == nil && receipt.ReplyVerified && !receipt.DispatchUncertain && macResultMatchesArgument(macOutcomePolicy(env), receipt.Result, value)
		ref, saveErr := emit("macos.appleevent.operation", map[string]any{"succeeded": success, "dispatch_attempted": receipt.Dispatched, "dispatch_uncertain": receipt.DispatchUncertain, "worker_closed": receipt.WorkerClosed, "redaction": "arguments and reply encrypted; explicit artifact permission required"}, appleEventAudit{args, receipt})
		if ref != "" {
			*refs = append(*refs, ref)
		}
		if !success || saveErr != nil {
			c.AppleFailed = true // No second call in this capture after an uncertain/failed operation.
			return nil, errors.Join(errors.New("Apple Event call failed; no retry in this capture"), callErr, closeErr, saveErr)
		}
		*last = append(json.RawMessage(nil), receipt.Result...)
		return receipt.Result, nil
	}}
}
func (s *Service) appleEventProbe(ctx context.Context, a Account, env Environment, principal string, args map[string]any) (any, error) {
	p := env.AppleEventPolicy
	if p == nil {
		return nil, errors.New("Apple Event policy unavailable")
	}
	spec := workflow.Spec{Mode: "application-api", Transport: "native", ReadOnly: true, Operations: []string{p.Operation}, NativePolicySHA256: appleEventPolicyHash(env)}
	if e := authorizeAppleEvent(a, env, principal, spec); e != nil {
		return nil, e
	}
	if !allowedOperation(a, principal, "evidence.artifact") {
		return nil, errors.New("Apple Event discovery requires evidence.artifact permission")
	}
	run := stringArg(args, "run_id")
	c, e := s.capture(a.ID, run)
	if e != nil {
		return nil, e
	}
	if !c.mu.TryLock() {
		return nil, errors.New("macOS capture is busy or reserved")
	}
	reserved := c.WorkflowOwner != "" || c.TaskID != ""
	c.mu.Unlock()
	if reserved {
		return nil, errors.New("macOS capture is reserved")
	}
	raw, e := json.Marshal(args["input"])
	if e != nil {
		return nil, e
	}
	refs := []string{}
	var result json.RawMessage
	op := s.appleEventOperation(a, env, stringArg(args, "run_id"), "", &refs, &result)
	_, e = op.Handle(ctx, raw)
	if e != nil {
		return nil, e
	}
	return map[string]any{"result": result, "evidence_ref": refs[len(refs)-1]}, nil
}
func (s *Service) runAppleEventVersion(ctx context.Context, a Account, env Environment, run, owner string, v workflow.Version, input json.RawMessage, validation bool) (workflow.Result, error) {
	refs := []string{}
	var last json.RawMessage
	result, e := s.Workflows.RunApplication(ctx, v.ID, input, validation, []nativebroker.Operation{s.appleEventOperation(a, env, run, owner, &refs, &last)})
	result.NativeEvidence = refs
	if e == nil && (len(last) == 0 || !sameDBusJSON(result.Output, last)) {
		e = errors.New("Go output differs from the attested Apple Event reply")
	}
	return result, e
}
func (s *Service) runAppleEventJob(ctx context.Context, a Account, env Environment, j Job, v workflow.Version) (result workflow.Result, err error) {
	if err = authorizeAppleEvent(a, env, j.Principal, v.Spec); err != nil {
		return
	}
	started, e := s.startMacCapture(ctx, a, env, j.ID)
	if e != nil {
		return result, e
	}
	run := started.(map[string]any)["run_id"].(string)
	defer func() { err = errors.Join(err, s.finishOwnedWorkflowCapture(a.ID, run)) }()
	return s.runAppleEventVersion(ctx, a, env, run, j.ID, v, j.Input, false)
}
