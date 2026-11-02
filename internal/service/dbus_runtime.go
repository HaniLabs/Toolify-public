package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/nativebroker"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/spaces"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

func parseDBusArgument(key string, args json.RawMessage) (string, error) {
	var params map[string]json.RawMessage
	var value *string
	if json.Unmarshal(args, &params) != nil || len(params) != 1 || json.Unmarshal(params[key], &value) != nil || value == nil {
		return "", errors.New("D-Bus operation requires exactly its declared string argument")
	}
	return *value, nil
}

func (s *Service) dbusOperation(a Account, env Environment, run, owner string, refs *[]string, last *json.RawMessage) nativebroker.Operation {
	p := env.DBusPolicy
	return nativebroker.Operation{ID: p.Operation, ReadOnly: true, MaxCalls: p.Method.MaxCalls, Handle: func(ctx context.Context, args json.RawMessage) (json.RawMessage, error) {
		value, err := parseDBusArgument(p.Argument, args)
		if err != nil {
			return nil, err
		}
		c, err := s.capture(a.ID, run)
		if err != nil {
			return nil, err
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.DBusRPCError != nil {
			return nil, c.DBusRPCError
		}
		if c.Desktop == nil || c.WorkflowOwner != owner || c.Scope.EnvironmentID != env.ID || c.ctx.Err() != nil {
			return nil, errors.New("reserved Linux runtime required")
		}
		active, cancel := context.WithCancel(ctx)
		stop := context.AfterFunc(c.ctx, cancel)
		defer func() { stop(); cancel() }()
		if c.DBusRPC == nil {
			method := p.Method
			method.MaxCalls = 32 // total transport budget; each Go run has the stricter broker budget above
			c.DBusRPC, err = spaces.StartDBus(active, s.Spaces, *env.Space, c.Desktop.Binding, method, func(observer *spaces.Ownership) error {
				s.mu.Lock()
				defer s.mu.Unlock()
				owned := s.state.SpaceOwnership[run]
				if owned == nil || len(owned.Observers) >= 4 || owned.Target != observer.Target || owned.Home != observer.Home || owned.StateDir != observer.StateDir || owned.Binary != observer.Binary {
					return errors.New("matching Linux capture ownership required")
				}
				owned.Observers = append(owned.Observers, spaces.ObserverOwnership{PID: observer.PID, Identity: observer.Identity, ProcessGroup: observer.ProcessGroup})
				return s.save()
			})
			if err != nil {
				c.DBusRPCError = err
				return nil, err
			}
		}
		reply, err := c.DBusRPC.Call(active, value)
		if err != nil {
			return nil, err
		}
		raw, _ := json.Marshal(map[string]any{"arguments": json.RawMessage(args), "reply": reply})
		sum := sha256.Sum256(raw)
		ev, err := s.Evidence.Append(evidence.Event{RunID: run, AccountID: a.ID, EnvironmentID: env.ID, Kind: "linux.dbus.operation", ProcessID: reply.ProcessID, SessionID: c.Desktop.Binding.BootID, TargetID: c.Desktop.Binding.Space, TargetType: "linux-session-bus", Clock: evidence.Clock{Source: "linux-call-reply-epoch", Value: reply.Epoch, Unit: "seconds", Normalized: time.Now().UTC(), UncertaintyMS: -1, Basis: "host receipt; guest timestamp after verified reply, clock offset unknown"}, Data: map[string]any{"operation": p.Operation, "bus_id": reply.BusID, "owner": reply.Owner, "process_start": reply.ProcessStart, "policy_sha256": dbusPolicyHash(env), "bytes": len(raw), "sha256": hex.EncodeToString(sum[:]), "basis": "host-issued call to exact process-bound unique D-Bus owner; not a UI action", "redaction": "arguments and decoded reply encrypted; explicit artifact grant required"}}, raw)
		if err != nil {
			c.Coverage.Dropped++
			return nil, err
		}
		c.Coverage.Events++
		*refs = append(*refs, run+"/"+ev.ID)
		*last = append(json.RawMessage(nil), reply.Result...)
		return reply.Result, nil
	}}
}
func (s *Service) runDBusVersion(ctx context.Context, a Account, env Environment, run, owner string, v workflow.Version, input json.RawMessage, validation bool) (workflow.Result, error) {
	refs := []string{}
	var last json.RawMessage
	result, err := s.Workflows.RunApplication(ctx, v.ID, input, validation, []nativebroker.Operation{s.dbusOperation(a, env, run, owner, &refs, &last)})
	result.NativeEvidence = refs
	if err == nil && (len(refs) == 0 || !sameDBusJSON(result.Output, last)) {
		err = errors.New("Go output differs from the last attested D-Bus reply")
	}
	return result, err
}
func (s *Service) runDBusJob(ctx context.Context, a Account, env Environment, j Job, v workflow.Version) (result workflow.Result, err error) {
	if err = authorizeDBus(a, env, j.Principal, v.Spec); err != nil {
		return
	}
	started, e := s.startSpaceCapture(ctx, a, env, j.ID)
	if e != nil {
		return result, e
	}
	run := started.(map[string]any)["run_id"].(string)
	defer func() { err = errors.Join(err, s.finishOwnedWorkflowCapture(a.ID, run)) }()
	return s.runDBusVersion(ctx, a, env, run, j.ID, v, j.Input, false)
}
func (s *Service) validateDBus(ctx context.Context, a Account, env Environment, principal string, v workflow.Version, args map[string]any) (out any, err error) {
	if err = authorizeDBus(a, env, principal, v.Spec); err != nil {
		return nil, err
	}
	if !allowedOperation(a, principal, "evidence.artifact") {
		return nil, errors.New("D-Bus validation requires evidence.artifact permission")
	}
	var cases []workflow.Validation
	if decode(args["cases"], &cases) != nil || len(cases) < 2 || len(cases) > 20 {
		return nil, errors.New("D-Bus validation requires 2..20 distinct cases")
	}
	seen := map[string]bool{}
	bindings := make([]spaces.Binding, len(cases))
	for i, test := range cases {
		input, e := comparisonJSON(test.Input)
		if e != nil || seen[string(input)] {
			return nil, errors.New("distinct valid inputs required")
		}
		seen[string(input)] = true
		run, _, ok := strings.Cut(test.OutcomeEvidence, "/")
		if !ok {
			return nil, errors.New("outcome evidence required")
		}
		for _, ref := range v.Spec.Evidence {
			if strings.HasPrefix(ref, run+"/") {
				return nil, errors.New("fresh validation capture distinct from discovery required")
			}
		}
		actual, binding, e := s.storedDBusOutcome(a, env, test.OutcomeEvidence, v.Created)
		if e != nil || !sameDBusJSON(actual, test.Expected) {
			return nil, errors.New("expected result differs from fresh protected Linux JSON outcome")
		}
		bindings[i] = binding
	}
	started, e := s.startSpaceCapture(ctx, a, env, "")
	if e != nil {
		return nil, e
	}
	run := started.(map[string]any)["run_id"].(string)
	finished := false
	defer func() {
		if !finished {
			err = errors.Join(err, s.finishOwnedWorkflowCapture(a.ID, run))
		}
	}()
	c, e := s.capture(a.ID, run)
	if e != nil {
		return nil, e
	}
	owner := evidence.ID()
	c.mu.Lock()
	c.WorkflowOwner = owner
	binding := c.Desktop.Binding
	c.mu.Unlock()
	records := make([]workflow.Validation, 0, len(cases))
	for i, test := range cases {
		prior := bindings[i]
		if prior.ProcessID != binding.ProcessID || prior.ProcessStart != binding.ProcessStart || prior.BootID != binding.BootID || prior.WindowID != binding.WindowID {
			return nil, errors.New("app process/window changed since validation observation")
		}
		result, runErr := s.runDBusVersion(ctx, a, env, run, owner, v, test.Input, true)
		record := workflow.Validation{Input: test.Input, Expected: test.Expected, Actual: result.Output, OutcomeEvidence: test.OutcomeEvidence, NativeOutcome: "linux.dbus.json", Native: result.Native, NativeEvidence: result.NativeEvidence, Execution: result.Execution, At: time.Now().UTC(), Match: runErr == nil && sameDBusJSON(result.Output, test.Expected)}
		records = append(records, record)
		if !record.Match {
			_, saveErr := s.Workflows.RecordValidation(v.ID, record)
			return nil, errors.Join(errors.New("D-Bus Go result failed protected UI comparison"), runErr, saveErr)
		}
	}
	err = s.finishOwnedWorkflowCapture(a.ID, run)
	finished = true
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil || s.state.Accounts[a.ID].Revision != a.Revision || s.activityLocked(a.ID).blocked || s.state.Captures[run].State != "completed" {
		return nil, errors.New("D-Bus validation authority or cleanup changed before promotion")
	}
	for _, record := range records {
		v, err = s.Workflows.RecordValidation(v.ID, record)
		if err != nil {
			return nil, err
		}
	}
	return v, nil
}
