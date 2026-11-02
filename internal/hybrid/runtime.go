// Package hybrid combines host-declared Cua controls with fixed read-only HTTP
// operations. Credentials and the private HTTP broker never enter saved Go.
package hybrid

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/broker"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/interactive"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/nativebroker"
)

type Credentials func(context.Context) (cookie, origin string, err error)

// Credential material stays in coordinator memory and never enters saved Go.
type Credential struct {
	Cookie, Origin string
	Cookies        []broker.Cookie
	Expires        time.Time
}
type CredentialResolver func(context.Context) (Credential, error)
type Record func(broker.Audit) (string, error)
type Runtime struct {
	mu          sync.Mutex
	browser     *interactive.Browser
	rules       map[string]broker.Rule
	credentials CredentialResolver
	record      Record
	calls       map[string]int
	report      broker.Report
	refs        []string
}

func New(policy interactive.Policy, rules []broker.Rule, invoke interactive.Invoke, credentials Credentials, record Record) (*Runtime, error) {
	var resolve CredentialResolver
	if credentials != nil {
		resolve = func(ctx context.Context) (Credential, error) {
			cookie, origin, err := credentials(ctx)
			return Credential{Cookie: cookie, Origin: origin}, err
		}
	}
	return NewWithCredentials(policy, rules, invoke, resolve, record)
}

func NewWithCredentials(policy interactive.Policy, rules []broker.Rule, invoke interactive.Invoke, credentials CredentialResolver, record Record) (*Runtime, error) {
	browser, err := interactive.New(policy, invoke)
	if err != nil {
		return nil, err
	}
	if len(rules) < 1 || len(rules) > 28 || record == nil {
		return nil, errors.New("hybrid requires bounded HTTP rules and evidence recorder")
	}
	// Deep-copy query maps; changing caller policy cannot expand a running program.
	raw, err := json.Marshal(rules)
	if err != nil {
		return nil, err
	}
	var copied []broker.Rule
	if err = json.Unmarshal(raw, &copied); err != nil {
		return nil, err
	}
	r := &Runtime{browser: browser, rules: map[string]broker.Rule{}, credentials: credentials, record: record, calls: map[string]int{}, report: broker.Report{Calls: map[string]int{}, Events: []broker.Audit{}}}
	for _, rule := range copied {
		if broker.Validate(rule) != nil || rule.Write != nil || !rule.ReadOnly || !nativebroker.ValidID(rule.ID) || strings.HasPrefix(rule.ID, "browser.") || rule.MaxResponseBytes > 512<<10 || rule.Auth && credentials == nil {
			return nil, errors.New("hybrid HTTP authority requires fixed read-only rules, distinct IDs and bounded responses")
		}
		if _, ok := r.rules[rule.ID]; ok {
			return nil, errors.New("duplicate hybrid operation")
		}
		r.rules[rule.ID] = rule
	}
	return r, nil
}
func (r *Runtime) Operations(ids []string) ([]nativebroker.Operation, error) {
	if len(ids) < 2 || len(ids) > 32 {
		return nil, errors.New("hybrid requires 2..32 operations")
	}
	ui := []string{}
	httpIDs := []string{}
	seen := map[string]bool{}
	for _, id := range ids {
		if seen[id] {
			return nil, errors.New("duplicate hybrid operation")
		}
		seen[id] = true
		if _, ok := r.rules[id]; ok {
			httpIDs = append(httpIDs, id)
		} else {
			ui = append(ui, id)
		}
	}
	if len(ui) == 0 || len(httpIDs) == 0 {
		return nil, errors.New("hybrid requires both Cua and HTTP authority")
	}
	ops, err := r.browser.Operations(ui)
	if err != nil {
		return nil, err
	}
	for _, id := range httpIDs {
		rule := r.rules[id]
		ops = append(ops, nativebroker.Operation{ID: id, ReadOnly: true, MaxCalls: rule.MaxCalls, Handle: func(ctx context.Context, args json.RawMessage) (json.RawMessage, error) {
			return r.callHTTP(ctx, rule, args)
		}})
	}
	return ops, nil
}
func (r *Runtime) callHTTP(ctx context.Context, rule broker.Rule, args json.RawMessage) (json.RawMessage, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var input struct {
		Query map[string]string `json:"query"`
	}
	d := json.NewDecoder(bytes.NewReader(args))
	d.DisallowUnknownFields()
	var extra any
	if len(args) > 16<<10 || d.Decode(&input) != nil || d.Decode(&extra) != io.EOF {
		return nil, errors.New("hybrid HTTP accepts only bounded query parameters")
	}
	total := 0
	for _, n := range r.calls {
		total += n
	}
	if total >= 32 || r.calls[rule.ID] >= rule.MaxCalls {
		return nil, errors.New("hybrid HTTP request budget exhausted")
	}
	r.calls[rule.ID]++
	material := Credential{}
	if rule.Auth {
		var err error
		material, err = r.credentials(ctx)
		if err != nil || material.Cookie == "" && len(material.Cookies) == 0 || material.Origin != broker.Origin(rule.URL) {
			r.report.NeedsSignIn = true
			return nil, errors.New("needs-sign-in: matching verified browser credentials unavailable")
		}
	}
	// Each private broker is single-use. The outer runtime owns the cumulative
	// budget, so refreshing browser credentials cannot reset operation limits.
	single := rule
	single.MaxCalls = 1
	gate, err := broker.Start(ctx, broker.Options{Rules: []broker.Rule{single}, Cookie: material.Cookie, Cookies: material.Cookies, CredentialOrigin: material.Origin, CredentialExpires: material.Expires})
	if err != nil {
		if rule.Auth {
			r.report.NeedsSignIn = true
			return nil, errors.New("needs-sign-in: verified hybrid credential expired or invalid")
		}
		return nil, err
	}
	defer gate.Close()
	defer func() {
		gate.Close()
		report := gate.Report()
		r.report.NeedsSignIn = r.report.NeedsSignIn || report.NeedsSignIn
		r.report.Denied += report.Denied
		r.report.Omitted += report.Omitted
		for id, n := range report.Calls {
			r.report.Calls[id] += n
		}
		r.report.Events = append(r.report.Events, report.Events...)
	}()
	raw, _ := json.Marshal(broker.Request{Operation: rule.ID, Query: input.Query})
	req, err := http.NewRequestWithContext(ctx, "POST", gate.URL+"/v1/request", bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+gate.Token)
	client := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}
	res, err := client.Do(req)
	if err != nil {
		gate.Close()
		for _, audit := range gate.Report().Events {
			if ref, e := r.record(audit); e == nil && ref != "" {
				r.refs = append(r.refs, ref)
			}
		}
		return nil, errors.New("hybrid HTTP operation canceled or unavailable")
	}
	defer res.Body.Close()
	var result broker.Response
	if res.StatusCode != 200 || json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&result) != nil {
		return nil, r.recordResult(gate, errors.New("hybrid HTTP operation refused"))
	}
	if result.Status < 200 || result.Status >= 300 {
		return nil, r.recordResult(gate, errors.New("hybrid HTTP outcome is not successful"))
	}
	if err = r.recordResult(gate, nil); err != nil {
		return nil, err
	}
	return json.Marshal(result)
}
func (r *Runtime) recordResult(gate *broker.Server, operationErr error) error {
	gate.Close()
	for _, audit := range gate.Report().Events {
		ref, err := r.record(audit)
		if err != nil || ref == "" {
			return errors.Join(operationErr, errors.New("hybrid HTTP evidence unavailable"), err)
		}
		r.refs = append(r.refs, ref)
	}
	return operationErr
}
func (r *Runtime) Evidence() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append(r.browser.Evidence(), r.refs...)
}
func (r *Runtime) HTTPReport() broker.Report {
	r.mu.Lock()
	defer r.mu.Unlock()
	raw, _ := json.Marshal(r.report)
	var copy broker.Report
	json.Unmarshal(raw, &copy)
	return copy
}
