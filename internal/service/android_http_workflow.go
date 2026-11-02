package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/broker"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/operation"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

// The origin remap is explicit capture configuration, never inferred from a
// nearby UI event or silently applied by the execution broker.
func androidHTTPOrigin(env Environment, origin string) string {
	u, e := url.Parse(origin)
	if e != nil {
		return ""
	}
	if env.AndroidHTTPCapture != nil && env.AndroidHTTPCapture.EmulatorHostAlias && u.Hostname() == "10.0.2.2" {
		u.Host = net.JoinHostPort("127.0.0.1", u.Port())
	}
	return u.String()
}
func validateAndroidHTTPRules(env Environment) error {
	if len(env.Origins) == 0 && len(env.HTTPRules) == 0 {
		return nil
	}
	if env.Kind != "android-emulator" || env.AndroidWorkflowPolicy == nil || env.AndroidHTTPCapture == nil || env.HTTPProxy != nil || validateAndroidWorkflowPolicy(env) != nil {
		return errors.New("Android HTTP operations require an owned emulator with protected HTTP capture and android_policy; host proxy and authentication are unavailable")
	}
	if len(env.Origins) == 0 || len(env.HTTPRules) == 0 {
		return errors.New("Android HTTP origins and operations must both be declared")
	}
	for _, origin := range env.Origins {
		found := false
		for _, observed := range env.AndroidHTTPCapture.Origins {
			found = found || androidHTTPOrigin(env, observed) == origin
		}
		if !found {
			return errors.New("Android HTTP execution origin must match an explicitly captured origin or declared host alias")
		}
	}
	for _, rule := range env.HTTPRules {
		if rule.Method != "GET" || !rule.ReadOnly || rule.Auth || rule.Write != nil {
			return errors.New("Android HTTP operations currently require unauthenticated read-only GET")
		}
	}
	return nil
}
func androidHTTPPolicyHash(env Environment) string {
	raw, _ := json.Marshal(map[string]any{"android": interactivePolicyHash(env), "origins": env.Origins, "http_rules": env.HTTPRules})
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}
func authorizeAndroidHTTP(a Account, env Environment, principal string, spec workflow.Spec) ([]broker.Rule, error) {
	if len(spec.Evidence) > 64 || env.Kind != "android-emulator" || env.AndroidHTTPCapture == nil || env.AndroidWorkflowPolicy == nil || len(env.HTTPRules) == 0 || validateAndroidHTTPRules(env) != nil || spec.Mode != "http" || spec.Transport != "broker" || !spec.ReadOnly || spec.RequiresAuth || a.ExpectedIdentity != "" || spec.HTTPOutcomePolicySHA256 != androidHTTPPolicyHash(env) {
		return nil, errors.New("unsupported Android HTTP workflow or changed outcome/operation policy")
	}
	return authorizedHTTPRules(a, env, principal, spec)
}

// Every selected operation must be observed in a protected response path to
// a matching completed UI result. Exact value dependencies remain inferred;
// neither source process identity nor causality is established by admission.
func (s *Service) androidHTTPDiscovery(a Account, env Environment, spec workflow.Spec) error {
	type observation struct {
		run   string
		end   evidence.Event
		value json.RawMessage
	}
	observations := []observation{}
	for _, ref := range spec.Evidence {
		value, _, e := s.storedAndroidWorkflowOutcome(a, env, ref, time.Time{})
		if e == nil {
			run, id, _ := strings.Cut(ref, "/")
			end, _ := s.findEvent(a.ID, run, id)
			observations = append(observations, observation{run, end, value})
		}
	}
	matched := map[string]bool{}
	reachable := map[string]bool{}
	operations := map[string][]string{}
	proxyRows := []operation.ProxyObservation{}
	for _, ref := range spec.Evidence {
		run, id, ok := strings.Cut(ref, "/")
		if !ok {
			continue
		}
		event, found := s.findEvent(a.ID, run, id)
		if !found || event.EnvironmentID != env.ID || event.Kind != "network.http.flow" || event.Artifact == "" {
			continue
		}
		raw, e := s.Evidence.Raw(a.ID, run, event.Artifact)
		if e != nil || len(raw) > 400000 {
			continue
		}
		var flow struct {
			URL, Origin, Method string
			Status              int
			Failed              bool
			Request             struct {
				Body    []byte `json:"body_base64"`
				Omitted bool   `json:"body_omitted"`
			}
			Response *struct {
				Body    []byte `json:"body_base64"`
				Omitted bool   `json:"body_omitted"`
			}
		}
		if json.Unmarshal(raw, &flow) != nil || flow.Failed || flow.Status < 200 || flow.Status >= 300 || flow.Method != "GET" || flow.Request.Omitted || len(flow.Request.Body) != 0 || flow.Response == nil || flow.Response.Omitted || !json.Valid(flow.Response.Body) || !contains(env.AndroidHTTPCapture.Origins, flow.Origin) {
			continue
		}
		u, e := url.Parse(flow.URL)
		if e != nil || u.User != nil || u.Fragment != "" || u.Scheme+"://"+u.Host != flow.Origin {
			continue
		}
		u.RawQuery = ""
		u.ForceQuery = false
		endpoint := androidHTTPOrigin(env, u.String())
		for _, rule := range env.HTTPRules {
			if contains(spec.Operations, rule.ID) && rule.Method == flow.Method && rule.URL == endpoint {
				operations[ref] = append(operations[ref], rule.ID)
			}
		}
		if len(operations[ref]) == 0 {
			continue
		}
		proxyRows = append(proxyRows, operation.ProxyObservation{Event: event, Raw: raw})
		for _, obs := range observations {
			if obs.run == run && event.Sequence < obs.end.Sequence && sameDBusJSON(flow.Response.Body, obs.value) {
				reachable[ref] = true
			}
		}
	}
	analysis := operation.AnalyzeProxy(proxyRows)
	for i := 0; i < len(proxyRows); i++ {
		changed := false
		for _, dep := range analysis.Dependencies {
			for _, match := range dep.Matches {
				if reachable[match.TargetRequest] && !reachable[match.SourceRequest] {
					reachable[match.SourceRequest] = true
					changed = true
				}
			}
		}
		if !changed {
			break
		}
	}
	for ref := range reachable {
		for _, op := range operations[ref] {
			matched[op] = true
		}
	}
	for _, op := range spec.Operations {
		if !matched[op] {
			return errors.New("each Android HTTP operation requires a referenced protected response path to a matching completed UI outcome; intermediate value links remain inferred")
		}
	}
	return nil
}
func (s *Service) validateAndroidHTTP(ctx context.Context, a Account, env Environment, principal string, v workflow.Version, args map[string]any) (any, error) {
	rules, e := authorizeAndroidHTTP(a, env, principal, v.Spec)
	if e != nil {
		return nil, e
	}
	if !allowedOperation(a, principal, "evidence.artifact") {
		return nil, errors.New("Android HTTP validation requires evidence.artifact permission")
	}
	var cases []workflow.Validation
	if decode(args["cases"], &cases) != nil || len(cases) < 2 || len(cases) > 20 {
		return nil, errors.New("Android HTTP validation requires 2..20 fresh distinct cases")
	}
	runs := map[string]bool{}
	inputs := map[string]bool{}
	for _, test := range cases {
		input, e := androidWorkflowArgument(*env.AndroidWorkflowPolicy, test.Input)
		if e != nil || inputs[input] {
			return nil, errors.New("distinct valid Android inputs required")
		}
		inputs[input] = true
		run, _, ok := strings.Cut(test.OutcomeEvidence, "/")
		if !ok || runs[run] {
			return nil, errors.New("separate completed outcome captures required")
		}
		runs[run] = true
		for _, ref := range v.Spec.Evidence {
			if strings.HasPrefix(ref, run+"/") {
				return nil, errors.New("validation capture must differ from discovery")
			}
		}
		value, _, e := s.storedAndroidWorkflowOutcome(a, env, test.OutcomeEvidence, v.Created)
		if e != nil || !sameDBusJSON(value, test.Expected) || !androidWorkflowEcho(*env.AndroidWorkflowPolicy, value, input) {
			return nil, errors.New("expected result/input must match fresh protected Android UI outcome")
		}
	}
	return s.Workflows.ValidateAuthorized(ctx, v.ID, cases, "", rules)
}
