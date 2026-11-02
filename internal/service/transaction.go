package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/broker"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/jsonvalue"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

// ApprovalPlan is immutable review material. Digest excludes only its own field;
// approval, submission and receipt are separate durable job facts.
type ApprovalPlan struct {
	Digest           string            `json:"digest"`
	JobID            string            `json:"job_id"`
	AccountID        string            `json:"account_id"`
	AccountRevision  uint64            `json:"account_revision"`
	EnvironmentID    string            `json:"environment_id"`
	Identity         string            `json:"identity"`
	VersionID        string            `json:"version_id"`
	SourceSHA256     string            `json:"source_sha256"`
	BinarySHA256     string            `json:"binary_sha256"`
	InputSHA256      string            `json:"input_sha256"`
	ValidationSHA256 string            `json:"validation_sha256,omitempty"`
	Rule             broker.Rule       `json:"operation"`
	Fields           map[string]string `json:"fields"`
	Expires          time.Time         `json:"expires"`
}
type Transaction struct {
	Key       string          `json:"idempotency_key"`
	State     string          `json:"state"` // submitted means possibly sent, never safe to retry
	Submitted time.Time       `json:"submitted"`
	Verified  time.Time       `json:"verified,omitempty"`
	Receipt   *broker.Receipt `json:"receipt,omitempty"`
}

func digest(v any) string {
	b, _ := json.Marshal(v)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
func planDigest(p ApprovalPlan) string { p.Digest = ""; return digest(p) }
func uncertain(j Job) bool             { return j.Transaction != nil && j.Transaction.State == "submitted" }
func jobExecutionOperation(j Job) string {
	if j.Validation != nil {
		return "workflow.validate"
	}
	return "workflow.run"
}
func (s *Service) makePlan(a Account, env Environment, j Job, v workflow.Version) (ApprovalPlan, error) {
	var p ApprovalPlan
	rules, err := authorizedHTTPRules(a, env, j.Principal, v.Spec)
	if err != nil {
		return p, err
	}
	if v.Spec.ReadOnly || len(rules) != 1 || rules[0].Write == nil || !v.Built || (j.Validation == nil && !v.Validated) {
		return p, errors.New("write requires a built broker workflow and approved fresh validation before normal runs")
	}
	var fields map[string]string
	if len(j.Input) > 12<<10 || json.Unmarshal(j.Input, &fields) != nil || fields == nil {
		return p, errors.New("write input must be an object of bounded string fields")
	}
	if err = broker.CheckFields(rules[0].Write.Fields, fields); err != nil {
		return p, err
	}
	p = ApprovalPlan{JobID: j.ID, AccountID: a.ID, AccountRevision: a.Revision, EnvironmentID: env.ID, Identity: a.ExpectedIdentity, VersionID: v.ID, SourceSHA256: v.SourceSHA256, BinarySHA256: v.BinarySHA256, InputSHA256: digest(fields), Rule: rules[0], Fields: fields, Expires: time.Now().UTC().Add(10 * time.Minute)}
	if j.Validation != nil {
		p.ValidationSHA256 = digest(j.Validation)
	}
	if j.Plan != nil {
		p.Expires = j.Plan.Expires
	}
	p.Digest = planDigest(p)
	return p, nil
}
func (s *Service) checkPlanLocked(a Account, env Environment, j Job) error {
	if j.Plan == nil || !j.Plan.Expires.After(time.Now()) || j.Plan.Digest != planDigest(*j.Plan) {
		return errors.New("approval plan missing, changed or expired; create a new job")
	}
	v, err := s.Workflows.Get(j.VersionID)
	if err != nil {
		return err
	}
	p, err := s.makePlan(a, env, j, v)
	if err != nil {
		return err
	}
	if p.Digest != j.Plan.Digest {
		return errors.New("account, workflow or input changed since approval plan")
	}
	if !allowedOperation(a, j.Principal, jobExecutionOperation(j)) {
		return errors.New("job creator no longer has execution authority")
	}
	for _, other := range s.state.Jobs {
		if other.ID != j.ID && other.AccountID == j.AccountID && uncertain(other) && other.Plan != nil && other.Plan.Identity == p.Identity && other.Plan.Rule.URL == p.Rule.URL && reflect.DeepEqual(other.Plan.Fields, p.Fields) {
			return fmt.Errorf("equivalent submission %s is unresolved; reconcile it first", other.ID)
		}
	}
	return nil
}

// prepareWrites saves the entire batch before exposing any approval. It never
// starts a process or a network request, including during workflow validation.
func (s *Service) prepareWrites(a Account, env Environment, principal, id string, inputs []json.RawMessage, cases []workflow.Validation) ([]Job, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing || s.activityLocked(a.ID).blocked || s.state.Accounts[a.ID].Revision != a.Revision {
		return nil, errors.New("account authority changed")
	}
	v, err := s.Workflows.Get(id)
	if err != nil || v.Spec.AccountID != a.ID {
		return nil, errors.New("workflow unavailable")
	}
	jobs := []Job{}
	for i, input := range inputs {
		if err := workflow.ValidateInput(v.Spec, input); err != nil {
			return nil, err
		}
		j := Job{Principal: principal, ID: evidence.ID(), AccountID: a.ID, VersionID: id, State: "needs-approval", Input: input, Created: time.Now().UTC(), Updated: time.Now().UTC()}
		if cases != nil {
			c := workflow.Validation{Input: input, Expected: cases[i].Expected, OutcomeEvidence: cases[i].OutcomeEvidence}
			j.Validation = &c
		}
		p, err := s.makePlan(a, env, j, v)
		if err != nil {
			return nil, err
		}
		j.Plan = &p
		if err = s.checkPlanLocked(a, env, j); err != nil {
			return nil, err
		}
		jobs = append(jobs, j)
	}
	for _, j := range jobs {
		s.state.Jobs[j.ID] = j
	}
	if err = s.save(); err != nil {
		for _, j := range jobs {
			delete(s.state.Jobs, j.ID)
		}
		return nil, err
	}
	return jobs, nil
}
func (s *Service) approveJob(a Account, env Environment, args map[string]any) (Job, error) {
	// launchJob repeats these checks under the same lock that claims execution.
	s.mu.Lock()
	j, ok := s.state.Jobs[stringArg(args, "job_id")]
	s.mu.Unlock()
	if !ok || j.AccountID != a.ID || j.State != "needs-approval" || j.Plan == nil || stringArg(args, "plan_digest") != j.Plan.Digest {
		return Job{}, errors.New("pending job and exact reviewed plan digest required")
	}
	j.ApprovedAt = time.Now().UTC()
	return s.launchJob(a, env, j)
}
func (s *Service) writeGrant(a Account, env Environment, j Job) *broker.Grant {
	if j.Plan == nil {
		return nil
	}
	return &broker.Grant{Operation: j.Plan.Rule.ID, Key: j.ID, Identity: j.Plan.Identity, Fields: j.Plan.Fields, BeforeSend: func(ctx context.Context) error {
		s.mu.Lock()
		defer s.mu.Unlock()
		current := s.state.Jobs[j.ID]
		account := s.state.Accounts[a.ID]
		if ctx.Err() != nil || s.closing || account.State == "disconnected" || s.activityLocked(a.ID).blocked || account.Revision != a.Revision || current.State != "running" || current.ApprovedAt.IsZero() || current.Transaction != nil {
			return errors.New("approval no longer executable")
		}
		if err := s.checkPlanLocked(account, env, current); err != nil {
			return err
		}
		current.Transaction = &Transaction{Key: j.ID, State: "submitted", Submitted: time.Now().UTC()}
		current.Updated = time.Now().UTC()
		s.state.Jobs[j.ID] = current
		// A failed/ambiguous persistence attempt stays uncertain in memory. Never
		// roll back an intent that might have reached stable storage.
		return s.save()
	}, Record: func(receipt broker.Receipt) error { return s.recordReceipt(j.ID, receipt) }}
}
func (s *Service) recordReceipt(id string, receipt broker.Receipt) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	j := s.state.Jobs[id]
	if j.Transaction == nil || j.Plan == nil || receipt.Key != j.ID || receipt.Identity != j.Plan.Identity || receipt.Status != "committed" || !reflect.DeepEqual(receipt.Fields, j.Plan.Fields) {
		return errors.New("receipt does not match saved submission")
	}
	tx := *j.Transaction
	tx.State = "verified"
	tx.Verified = time.Now().UTC()
	tx.Receipt = &receipt
	j.Transaction = &tx
	j.Updated = time.Now().UTC()
	s.state.Jobs[id] = j
	return s.save()
}
func (s *Service) reconcileJob(ctx context.Context, a Account, env Environment, id string) (Job, error) {
	s.mu.Lock()
	j, ok := s.state.Jobs[id]
	if !ok || j.AccountID != a.ID || j.State != "needs-reconciliation" || j.Transaction == nil || (j.Transaction.State != "submitted" && j.Transaction.State != "verified") || j.Plan == nil {
		s.mu.Unlock()
		return Job{}, errors.New("job has no unresolved submission")
	}
	if s.leases[env.ID] != "" {
		s.mu.Unlock()
		return Job{}, errors.New("environment busy")
	}
	s.leases[env.ID] = id
	s.mu.Unlock()
	defer func() { s.mu.Lock(); delete(s.leases, env.ID); s.mu.Unlock() }()
	material, err := s.session(ctx, a)
	if err == nil && material.Origin != broker.Origin(j.Plan.Rule.URL) {
		err = errors.New("receipt credential origin does not match saved plan")
	}
	if err == nil {
		var receipt broker.Receipt
		receipt, err = broker.Verify(ctx, j.Plan.Rule, broker.Grant{Key: j.ID, Identity: j.Plan.Identity, Fields: j.Plan.Fields}, material.Cookie)
		if err == nil {
			err = s.recordReceipt(j.ID, receipt)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	j = s.state.Jobs[id]
	if err != nil {
		j.Error = err.Error()
	} else {
		j.State = "reconciled"
		j.Error = "submission confirmed by independent receipt; workflow output was not recovered"
	}
	j.Updated = time.Now().UTC()
	s.state.Jobs[id] = j
	if saveErr := s.save(); saveErr != nil {
		return j, saveErr
	}
	return j, err
}
func (s *Service) prepareWriteValidation(a Account, env Environment, principal string, v workflow.Version, cases []workflow.Validation) ([]Job, error) {
	if len(cases) < 2 || len(cases) > 20 {
		return nil, errors.New("validation requires 2..20 cases")
	}
	inputs := []json.RawMessage{}
	seen := map[string]bool{}
	for _, c := range cases {
		input, err := comparisonJSON(c.Input)
		if _, e := comparisonJSON(c.Expected); err != nil || e != nil {
			return nil, errors.New("validation input/expected must be JSON")
		}
		key := string(input)
		if seen[key] {
			return nil, errors.New("validation inputs must differ")
		}
		seen[key] = true
		inputs = append(inputs, c.Input)
	}
	return s.prepareWrites(a, env, principal, v.ID, inputs, cases)
}

// comparisonJSON is only a comparison key; preserve original numeric tokens on the wire.
func comparisonJSON(raw []byte) ([]byte, error) { return jsonvalue.Canonical(raw) }
func equalJSON(a, b json.RawMessage) bool       { return jsonvalue.Equal(a, b) }
