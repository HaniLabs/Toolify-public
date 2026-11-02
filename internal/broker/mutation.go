package broker

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/language"
)

// WritePolicy is a deliberately narrow application contract: one JSON POST,
// provider-side idempotency, and an independent read-only receipt lookup. The
// owner must verify those endpoint semantics; HTTP status alone is not proof.
type WritePolicy struct {
	Fields    map[string]Parameter `json:"fields"`
	VerifyURL string               `json:"verify_url"`
}
type Receipt struct {
	Key      string            `json:"idempotency_key"`
	Identity string            `json:"identity"`
	Status   string            `json:"status"`
	Fields   map[string]string `json:"fields"`
}

// Grant is supplied only by the coordinator, never by workflow input. BeforeSend
// must durably consume approval and record intent before returning success.
type Grant struct {
	Operation, Key, Identity string
	Fields                   map[string]string
	BeforeSend               func(context.Context) error
	Record                   func(Receipt) error
}

func CheckFields(policy map[string]Parameter, fields map[string]string) error {
	if len(fields) != len(policy) {
		return errors.New("write fields must exactly match the declared contract")
	}
	for key, p := range policy {
		value, ok := fields[key]
		if !ok || len(value) > p.MaxBytes {
			return errors.New("write field outside declared limit")
		}
		if p.Pattern != "" {
			pattern, err := regexp.Compile("^(?:" + p.Pattern + ")$")
			if err != nil {
				return errors.New("invalid write field policy")
			}
			if !pattern.MatchString(value) {
				return errors.New("write field outside declared pattern")
			}
		}
	}
	return nil
}
func ValidateWrite(rule Rule) error {
	if rule.Proxy != nil {
		return errors.New("proxy routing is not supported for consequential operations")
	}
	if rule.Method != "POST" || rule.ReadOnly || rule.Network != "loopback" || rule.MaxCalls != 1 || len(rule.Query) != 0 || !rule.Auth || rule.Write == nil {
		return errors.New("write contract requires authenticated loopback POST, one call and no query")
	}
	if len(rule.Write.Fields) < 1 || len(rule.Write.Fields) > 16 {
		return errors.New("write contract requires 1..16 fields")
	}
	check := rule
	check.Write = nil
	check.ReadOnly = true
	check.Method = "GET"
	check.Query = rule.Write.Fields
	if err := Validate(check); err != nil {
		return err
	}
	for _, p := range rule.Write.Fields {
		if !p.Required {
			return errors.New("every write field must be required")
		}
	}
	check.URL = rule.Write.VerifyURL
	check.Query = nil
	if Origin(check.URL) != Origin(rule.URL) {
		return errors.New("receipt endpoint must have the same credential origin")
	}
	return Validate(check)
}

// Verify never submits a mutation. Absence, pending status, wrong identity/key,
// mismatched fields or a transport failure all leave the outcome unresolved.
func Verify(ctx context.Context, rule Rule, grant Grant, cookie string) (Receipt, error) {
	var receipt Receipt
	if err := ValidateWrite(rule); err != nil {
		return receipt, err
	}
	if cookie == "" || grant.Identity == "" || grant.Key == "" {
		return receipt, errors.New("verified account session and transaction key required")
	}
	verifyRule := rule
	verifyRule.URL = rule.Write.VerifyURL
	verifyRule.Method = "GET"
	verifyRule.ReadOnly = true
	verifyRule.Write = nil
	client := &http.Client{Transport: transport(verifyRule), Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	target, _ := url.Parse(rule.Write.VerifyURL)
	q := url.Values{}
	q.Set("idempotency_key", grant.Key)
	target.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, "GET", target.String(), nil)
	if err != nil {
		return receipt, err
	}
	req.Header.Set("Cookie", cookie)
	if len(rule.Languages) > 0 {
		req.Header.Set("Accept-Language", language.Header(rule.Languages))
	}
	resp, err := client.Do(req)
	if err != nil {
		return receipt, errors.New("receipt lookup failed; outcome remains uncertain")
	}
	defer resp.Body.Close()
	if resp.StatusCode == 401 {
		return receipt, errors.New("needs-sign-in: receipt endpoint returned 401")
	}
	if resp.StatusCode != 200 {
		return receipt, errors.New("receipt unavailable; absence is not proof that submission failed")
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, int64(rule.MaxResponseBytes)+1))
	if err != nil || len(raw) > rule.MaxResponseBytes {
		return receipt, errors.New("receipt exceeded response budget")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&receipt) != nil {
		return Receipt{}, errors.New("invalid receipt")
	}
	var extra any
	if dec.Decode(&extra) != io.EOF {
		return Receipt{}, errors.New("invalid trailing receipt data")
	}
	if receipt.Key != grant.Key || receipt.Identity != grant.Identity || receipt.Status != "committed" || !reflect.DeepEqual(receipt.Fields, grant.Fields) {
		return Receipt{}, errors.New("receipt does not confirm the approved account, key and fields")
	}
	return receipt, nil
}
func (s *Server) handleWrite(w http.ResponseWriter, r *http.Request, rule Rule, input Request, event Audit) {
	grant := s.grant
	if grant == nil || grant.Operation != rule.ID || len(input.Query) != 0 || !reflect.DeepEqual(input.Body, grant.Fields) {
		s.fail(w, event, 403, "request does not match the approved transaction")
		return
	}
	if err := CheckFields(rule.Write.Fields, input.Body); err != nil {
		s.fail(w, event, 403, err.Error())
		return
	}
	s.mu.Lock()
	if s.report.Calls[rule.ID] != 0 {
		s.mu.Unlock()
		s.fail(w, event, 409, "transaction already attempted; reconcile instead of repeating")
		return
	}
	s.report.Calls[rule.ID]++
	s.mu.Unlock()
	if err := grant.BeforeSend(r.Context()); err != nil {
		s.fail(w, event, 409, "approval could not be durably consumed; request not sent")
		return
	}
	body, _ := json.Marshal(grant.Fields)
	req, err := http.NewRequestWithContext(r.Context(), "POST", rule.URL, bytes.NewReader(body))
	if err != nil {
		s.fail(w, event, 502, "submission preparation failed; reconcile outcome")
		return
	}
	// Disable replay even for transports that recognize Idempotency-Key. Every
	// execution gets a fresh transport with connection reuse disabled as well.
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cookie", s.cookie)
	if len(rule.Languages) > 0 {
		req.Header.Set("Accept-Language", language.Header(rule.Languages))
	}
	req.Header.Set("Idempotency-Key", grant.Key)
	resp, _ := s.clients[rule.ID].Do(req)
	if resp != nil {
		event.Status = resp.StatusCode
		resp.Body.Close()
	}
	receipt, err := Verify(r.Context(), rule, *grant, s.cookie)
	if err != nil {
		s.fail(w, event, 502, "submission outcome is unverified; reconciliation required")
		return
	}
	if err = grant.Record(receipt); err != nil {
		s.fail(w, event, 502, "receipt could not be saved; reconciliation required")
		return
	}
	raw, _ := json.Marshal(receipt)
	event.Bytes = len(raw)
	s.record(event)
	json.NewEncoder(w).Encode(Response{Status: 200, ContentType: "application/json", Body: base64.StdEncoding.EncodeToString(raw)})
}
