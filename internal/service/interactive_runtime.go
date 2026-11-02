package service

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/interactive"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

func (s *Service) interactiveAdapter(a Account, env Environment, run, owner string, input json.RawMessage) (*interactive.Browser, error) {
	if env.InteractivePolicy.CompositePage != nil {
		input = append(json.RawMessage(nil), input...)
		base := s.browserInvoke(a, env, run, owner)
		invoke := func(ctx context.Context, tool string, args map[string]any) (interactive.Observation, error) {
			if tool == "browser_json_snapshot" {
				if len(args) != 0 {
					return interactive.Observation{}, errors.New("composite observation arguments are coordinator-owned")
				}
				args = map[string]any{"input": input}
			}
			return base(ctx, tool, args)
		}
		return interactive.NewBoundComposite(*env.InteractivePolicy, input, env.Origins, invoke)
	}
	return interactive.New(*env.InteractivePolicy, s.browserInvoke(a, env, run, owner))
}
func (s *Service) browserInvoke(a Account, env Environment, run, owner string) interactive.Invoke {
	return func(ctx context.Context, tool string, args map[string]any) (interactive.Observation, error) {
		if a.ExpectedIdentity != "" {
			if _, err := s.handoff(ctx, a, env, run); err != nil {
				return interactive.Observation{}, err
			}
		}
		result, err := s.actionFor(ctx, a.ID, env, map[string]any{"run_id": run, "tool": tool, "arguments": args}, owner)
		if err != nil {
			return interactive.Observation{}, err
		}
		var end struct {
			Result   json.RawMessage `json:"result"`
			Evidence string          `json:"evidence_ref"`
		}
		if err = decode(result, &end); err != nil {
			return interactive.Observation{}, err
		}
		return interactive.Observation{Result: end.Result, Evidence: end.Evidence}, nil
	}
}

// Caller holds capture.mu. Read the protected Cua snapshot, never Go output or
// a browser network response as a substitute for the independently visible UI.
func (s *Service) matchInteractiveOutcome(account string, env Environment, c *Capture, ref string, expected json.RawMessage) bool {
	run, _, ok := strings.Cut(ref, "/")
	if !ok || run != c.Scope.RunID || c.Browser == nil || c.Scope.EnvironmentID != env.ID {
		return false
	}
	return s.matchProtectedBrowserOutcome(account, env, ref, c.Browser.TargetID, expected)
}

// HTTP validation uses a completed fresh capture, whose exact browser target
// remains in the durable coordinator record after the process has closed.
func (s *Service) matchStoredBrowserOutcome(account string, env Environment, ref string, expected json.RawMessage) bool {
	run, _, ok := strings.Cut(ref, "/")
	if !ok {
		return false
	}
	s.mu.Lock()
	record, found := s.state.Captures[run]
	s.mu.Unlock()
	if !found || record.RunID != run || record.AccountID != account || record.EnvironmentID != env.ID || record.State != "completed" || record.cleanupUnresolved() {
		return false
	}
	return s.matchProtectedBrowserOutcome(account, env, ref, record.BrowserTargetID, expected)
}
func (s *Service) matchProtectedBrowserOutcome(account string, env Environment, ref, target string, expected json.RawMessage) bool {
	run, id, ok := strings.Cut(ref, "/")
	if !ok || target == "" || !json.Valid(expected) || len(expected) > 64<<10 {
		return false
	}
	event, found := s.findEvent(account, run, id)
	if !found || event.EnvironmentID != env.ID || event.Kind != "action.end" || event.Data["tool"] != "get_browser_state" || event.Data["succeeded"] != true || event.Artifact == "" {
		return false
	}
	raw, err := s.Evidence.Raw(account, run, event.Artifact)
	if err != nil || len(raw) > 2<<20 {
		return false
	}
	var snap struct {
		Target   string `json:"target_id"`
		Snapshot *struct {
			Complete *bool `json:"complete"`
		} `json:"snapshot"`
		Page struct {
			URL string `json:"url"`
		} `json:"page"`
		Content []struct {
			Name       *string `json:"name"`
			Frame      string  `json:"frame"`
			Visibility string  `json:"visibility"`
		} `json:"content_refs"`
	}
	if json.Unmarshal(raw, &snap) != nil || snap.Target != target || len(snap.Content) > 2048 {
		return false
	}
	// A bounded semantic snapshot can omit matching nodes. Never use an
	// explicitly incomplete result to establish uniqueness or a full outcome.
	// Older stored evidence has no completeness metadata and retains its
	// existing behavior; it is not proof of a complete snapshot.
	if snap.Snapshot != nil && (snap.Snapshot.Complete == nil || !*snap.Snapshot.Complete) {
		return false
	}
	normalize := func(raw string) string {
		u, e := url.Parse(raw)
		if e != nil {
			return ""
		}
		if u.Path == "" {
			u.Path = "/"
		}
		return u.String()
	}
	allowed := false
	if env.InteractivePolicy != nil {
		for _, page := range env.InteractivePolicy.Pages {
			allowed = allowed || normalize(page) == snap.Page.URL
		}
	} else {
		page, err := url.Parse(snap.Page.URL)
		allowed = err == nil && page.User == nil && page.Host != "" && contains(env.Origins, page.Scheme+"://"+page.Host)
	}
	if !allowed {
		return false
	}
	if env.InteractivePolicy != nil && env.InteractivePolicy.TextOutcome != nil {
		projection := env.InteractivePolicy.TextOutcome
		if normalize(env.InteractivePolicy.Pages[projection.Page]) != snap.Page.URL {
			return false
		}
		texts := []string{}
		for _, node := range snap.Content {
			if node.Name != nil && node.Frame == "main" && node.Visibility == "in_viewport" {
				texts = append(texts, *node.Name)
			}
		}
		actual, err := interactive.ProjectText(*projection, texts)
		return err == nil && equalJSON(actual, expected)
	}
	matches := 0
	for _, node := range snap.Content {
		if node.Name != nil && node.Frame == "main" && node.Visibility == "in_viewport" && len(*node.Name) <= 64<<10 && json.Valid([]byte(*node.Name)) && equalJSON([]byte(*node.Name), expected) {
			matches++
		}
	}
	return matches == 1
}
func (s *Service) freshInteractiveOutcome(ctx context.Context, a Account, env Environment, run, owner string, expected json.RawMessage) (string, error) {
	result, err := s.actionFor(ctx, a.ID, env, map[string]any{"run_id": run, "tool": "get_browser_state", "arguments": map[string]any{"snapshot_format": "semantic_v2"}}, owner)
	if err != nil {
		return "", err
	}
	ref := result.(map[string]any)["evidence_ref"].(string)
	c, err := s.capture(a.ID, run)
	if err != nil {
		return ref, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.LastSnapshot != ref || !s.matchInteractiveOutcome(a.ID, env, c, ref, expected) {
		return ref, errors.New("interactive output does not match a fresh protected visible outcome")
	}
	return ref, nil
}

func (s *Service) matchWorkflowBrowserOutcome(account string, env Environment, c *Capture, ref string, input, expected json.RawMessage, created time.Time) bool {
	if env.InteractivePolicy == nil || env.InteractivePolicy.CompositePage == nil {
		return s.matchInteractiveOutcome(account, env, c, ref, expected)
	}
	contract, err := compositeDOMPolicy(env)
	return err == nil && s.matchCompositeDOM(account, env, c, ref, input, expected, created, contract)
}

func (s *Service) freshWorkflowBrowserOutcome(ctx context.Context, a Account, env Environment, run, owner string, input, expected json.RawMessage, created time.Time) (string, error) {
	if env.InteractivePolicy == nil || env.InteractivePolicy.CompositePage == nil {
		return s.freshInteractiveOutcome(ctx, a, env, run, owner, expected)
	}
	result, err := s.actionFor(ctx, a.ID, env, map[string]any{"run_id": run, "tool": "browser_json_snapshot", "arguments": map[string]any{"input": input}}, owner)
	if err != nil {
		return "", err
	}
	ref, ok := result.(map[string]any)["evidence_ref"].(string)
	if !ok || ref == "" {
		return "", errors.New("composite observation missing evidence")
	}
	c, err := s.capture(a.ID, run)
	if err != nil {
		return ref, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.WorkflowOwner != owner || !s.matchWorkflowBrowserOutcome(a.ID, env, c, ref, input, expected, created) {
		return ref, errors.New("composite output does not match fresh protected DOM")
	}
	return ref, nil
}
func (s *Service) runInteractiveJob(ctx context.Context, a Account, env Environment, j Job, v workflow.Version) (result workflow.Result, err error) {
	if _, err = authorizedWorkflowRules(a, env, j.Principal, v.Spec); err != nil {
		return
	}
	run := j.CaptureRunID
	if run == "" {
		started, e := s.startCaptureFor(ctx, a, env, j.ID)
		if e != nil {
			return result, e
		}
		run = started.(map[string]any)["run_id"].(string)
	} else {
		c, e := s.capture(a.ID, run)
		if e != nil {
			return result, e
		}
		c.mu.Lock()
		bound := c.WorkflowOwner == j.ID && c.RecoveryJobID == "" && c.Scope.EnvironmentID == env.ID
		c.mu.Unlock()
		if !bound {
			return result, errors.New("resumed browser ownership changed")
		}
	}
	defer func() {
		if err != nil && strings.HasPrefix(err.Error(), "needs-sign-in:") && j.RecoveryAttempts < 3 && ctx.Err() == nil {
			if keepErr := s.retainInteractiveRecovery(ctx, a, env, j, run); keepErr == nil {
				return
			} else {
				err = errors.Join(errors.New("interactive recovery retention failed"), keepErr, err)
			}
		}
		err = errors.Join(err, s.finishOwnedWorkflowCapture(a.ID, run))
	}()
	if v.Spec.RequiresAuth {
		if _, err = s.handoff(ctx, a, env, run); err != nil {
			return
		}
	}
	result, err = s.executeBrowserWorkflow(ctx, a, env, j.Principal, v, j.Input, false, run, j.ID)
	if v.Spec.RequiresAuth && ctx.Err() == nil {
		if _, authErr := s.handoff(ctx, a, env, run); authErr != nil {
			err = authErr
			return
		}
	}
	if err == nil {
		ref, e := s.freshWorkflowBrowserOutcome(ctx, a, env, run, j.ID, j.Input, result.Output, v.Created)
		if ref != "" {
			appendBrowserEvidence(&result, v.Spec.Mode, ref)
		}
		err = e
		if err == nil && v.Spec.RequiresAuth {
			_, err = s.handoff(ctx, a, env, run)
		}
	}
	return
}
func (s *Service) validateInteractive(ctx context.Context, a Account, env Environment, principal string, v workflow.Version, args map[string]any) (any, error) {
	if _, err := authorizedWorkflowRules(a, env, principal, v.Spec); err != nil {
		return nil, err
	}
	if !allowedOperation(a, principal, "evidence.artifact") {
		return nil, errors.New("interactive validation requires evidence.artifact permission")
	}
	var cases []workflow.Validation
	if err := decode(args["cases"], &cases); err != nil {
		return nil, err
	}
	if len(cases) < 2 || len(cases) > 20 {
		return nil, errors.New("interactive validation requires 2..20 distinct cases")
	}
	run := ""
	seen := map[string]bool{}
	for _, c := range cases {
		canonical, err := comparisonJSON(c.Input)
		if err != nil {
			return nil, errors.New("invalid interactive input")
		}
		if seen[string(canonical)] {
			return nil, errors.New("distinct validation inputs required")
		}
		seen[string(canonical)] = true
		r, _, ok := strings.Cut(c.OutcomeEvidence, "/")
		if !ok || r == "" || run != "" && run != r {
			return nil, errors.New("interactive cases require one active outcome capture")
		}
		run = r
		for _, ref := range v.Spec.Evidence {
			if strings.HasPrefix(ref, run+"/") {
				return nil, errors.New("validation needs a fresh capture distinct from discovery")
			}
		}
	}
	capture, err := s.capture(a.ID, run)
	if err != nil {
		return nil, err
	}
	owner := evidence.ID()
	capture.mu.Lock()
	if capture.Browser == nil || capture.SiteLogin != nil || capture.TaskID != "" || capture.WorkflowOwner != "" || capture.Scope.EnvironmentID != env.ID {
		capture.mu.Unlock()
		return nil, errors.New("interactive validation requires an unreserved standalone browser capture")
	}
	for _, c := range cases {
		if !s.matchWorkflowBrowserOutcome(a.ID, env, capture, c.OutcomeEvidence, c.Input, c.Expected, v.Created) {
			capture.mu.Unlock()
			return nil, errors.New("expected result does not match protected visible JSON or configured text evidence")
		}
	}
	capture.WorkflowOwner = owner
	capture.mu.Unlock()
	defer func() { capture.mu.Lock(); capture.WorkflowOwner = ""; capture.mu.Unlock() }()
	results := []workflow.Validation{}
	for _, c := range cases {
		result, runErr := s.executeBrowserWorkflow(ctx, a, env, principal, v, c.Input, true, run, owner)
		after, observationErr := s.freshWorkflowBrowserOutcome(ctx, a, env, run, owner, c.Input, c.Expected, v.Created)
		if v.Spec.RequiresAuth {
			if _, authErr := s.handoff(ctx, a, env, run); authErr != nil {
				observationErr = errors.Join(observationErr, authErr)
			}
		}
		c.Broker = nil
		c.Native = nil
		c.NativeEvidence = nil
		c.NativeOutcome = ""
		c.Interactive = nil
		c.InteractiveEvidence = nil
		c.Hybrid = nil
		c.HybridEvidence = nil
		refs := []string{c.OutcomeEvidence}
		if v.Spec.Mode == "hybrid" {
			c.Hybrid = result.Hybrid
			c.Broker = result.Broker
			refs = append(refs, result.HybridEvidence...)
		} else {
			c.Interactive = result.Interactive
			refs = append(refs, result.InteractiveEvidence...)
		}
		if after != "" {
			refs = append(refs, after)
			c.OutcomeEvidence = after
		}
		if v.Spec.Mode == "hybrid" {
			c.HybridEvidence = refs
		} else {
			c.InteractiveEvidence = refs
		}
		c.Actual = result.Output
		c.Execution = result.Execution
		c.Match = runErr == nil && observationErr == nil && equalJSON(result.Output, c.Expected)
		c.At = time.Now().UTC()
		results = append(results, c)
		if !c.Match {
			_, saveErr := s.Workflows.RecordValidation(v.ID, c)
			return nil, errors.Join(errors.New("interactive execution failed fresh UI comparison"), runErr, observationErr, saveErr)
		}
	}
	capture.mu.Lock()
	defer capture.mu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.captures[run] != capture || s.state.Captures[run].State != "running" || s.state.Accounts[a.ID].Revision != a.Revision || s.activityLocked(a.ID).blocked {
		return nil, errors.New("interactive authority or capture changed before promotion")
	}
	for _, c := range results {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		v, err = s.Workflows.RecordValidation(v.ID, c)
		if err != nil {
			return nil, err
		}
	}
	return v, nil
}
