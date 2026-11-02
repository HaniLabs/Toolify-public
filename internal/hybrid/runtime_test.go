package hybrid

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/broker"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/interactive"
)

func TestScopedHybridPreservesCookiePathsAndCumulativeBudget(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		want := "sid=root-private"
		if r.URL.Path == "/api/read" {
			want = "sid=api-private; " + want
		}
		if r.Header.Get("Cookie") != want {
			t.Error("cookie scope lost")
		}
		fmt.Fprint(w, r.Header.Get("Cookie"))
	}))
	defer server.Close()
	u, _ := url.Parse(server.URL)
	cookies := []broker.Cookie{{Name: "sid", Value: "root-private", Domain: u.Hostname(), Path: "/"}, {Name: "sid", Value: "api-private", Domain: u.Hostname(), Path: "/api"}}
	rules := []broker.Rule{rule(server.URL), rule(server.URL)}
	for i := range rules {
		rules[i].Auth = true
		rules[i].MaxCalls = 1
	}
	rules[0].ID = "api.read"
	rules[0].URL = server.URL + "/api/read"
	rules[1].ID = "outside.read"
	rules[1].URL = server.URL + "/outside"
	var resolves atomic.Int32
	adapter, err := NewWithCredentials(policy(), rules, invoke, func(context.Context) (Credential, error) {
		resolves.Add(1)
		return Credential{Cookies: cookies, Origin: server.URL, Expires: time.Now().Add(time.Minute)}, nil
	}, record)
	if err != nil {
		t.Fatal(err)
	}
	ops, err := adapter.Operations([]string{"browser.snapshot", "api.read", "outside.read"})
	if err != nil {
		t.Fatal(err)
	}
	for _, op := range ops[1:] {
		raw, err := op.Handle(context.Background(), []byte(`{"query":{"q":"blue"}}`))
		if err != nil {
			t.Fatal(err)
		}
		var result broker.Response
		json.Unmarshal(raw, &result)
		body, _ := base64.StdEncoding.DecodeString(result.Body)
		if strings.Contains(string(body), "private") {
			t.Fatal("scoped credential echo escaped")
		}
	}
	if _, err := ops[1].Handle(context.Background(), []byte(`{"query":{"q":"blue"}}`)); err == nil {
		t.Fatal("fresh credentials reset budget")
	}
	if hits.Load() != 2 || resolves.Load() != 2 || len(adapter.Evidence()) != 2 {
		t.Fatal("unexpected request or authority refresh", hits.Load(), resolves.Load())
	}
}

func TestScopedHybridExpiryRequiresRecovery(t *testing.T) {
	for _, mode := range []string{"expired", "mixed", "inflight"} {
		t.Run(mode, func(t *testing.T) {
			var hits atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				w.WriteHeader(200)
				w.(http.Flusher).Flush()
				<-r.Context().Done()
			}))
			defer server.Close()
			u, _ := url.Parse(server.URL)
			r := rule(server.URL)
			r.Auth = true
			material := Credential{Cookies: []broker.Cookie{{Name: "sid", Value: "private-token", Domain: u.Hostname(), Path: "/"}}, Origin: server.URL, Expires: time.Now().Add(time.Minute)}
			switch mode {
			case "expired":
				material.Expires = time.Now().Add(-time.Second)
			case "mixed":
				material.Cookie = "sid=flat"
			case "inflight":
				material.Cookies[0].Expires = time.Now().Add(300 * time.Millisecond)
			}
			a, err := NewWithCredentials(policy(), []broker.Rule{r}, invoke, func(context.Context) (Credential, error) { return material, nil }, record)
			if err != nil {
				t.Fatal(err)
			}
			ops, err := a.Operations([]string{"browser.snapshot", r.ID})
			if err != nil {
				t.Fatal(err)
			}
			if _, err = ops[1].Handle(context.Background(), []byte(`{"query":{"q":"blue"}}`)); err == nil || !a.HTTPReport().NeedsSignIn {
				t.Fatal("credential failure not recoverable", err)
			}
			if mode == "inflight" && hits.Load() != 1 || mode != "inflight" && hits.Load() != 0 {
				t.Fatal("invalid dispatch", hits.Load())
			}
		})
	}
}

func policy() interactive.Policy {
	return interactive.Policy{ReadOnlyAssurance: true, ReadPage: true, Pages: map[string]string{"page": "http://127.0.0.1:7323/"}, MaxCalls: 8, MaxTextBytes: 100}
}
func invoke(ctx context.Context, tool string, args map[string]any) (interactive.Observation, error) {
	return interactive.Observation{Result: json.RawMessage(`{"page":{"url":"http://127.0.0.1:7323/"},"content_refs":[]}`), Evidence: "run/ui"}, nil
}
func record(a broker.Audit) (string, error) { return "run/http", nil }
func rule(url string) broker.Rule {
	return broker.Rule{ID: "catalog.lookup", URL: url + "/lookup", Method: "GET", Network: "loopback", ReadOnly: true, Query: map[string]broker.Parameter{"q": {Required: true, MaxBytes: 20}}, MaxCalls: 2, MaxResponseBytes: 4096}
}
func TestHybridFreshHostCredentialsPolicyCopyAndBudgets(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path != "/lookup" || r.URL.Query().Get("q") != "blue" {
			t.Error("expanded request", r.URL)
		}
		fmt.Fprint(w, r.Header.Get("Cookie"))
	}))
	defer server.Close()
	rules := []broker.Rule{rule(server.URL)}
	rules[0].Auth = true
	cookie := "session=first-private"
	adapter, err := New(policy(), rules, invoke, func(context.Context) (string, string, error) { return cookie, server.URL, nil }, record)
	if err != nil {
		t.Fatal(err)
	}
	rules[0].URL = server.URL + "/other"
	rules[0].Query["q"] = broker.Parameter{Required: false, MaxBytes: 1}
	rules[0].MaxCalls = 32
	ops, err := adapter.Operations([]string{"browser.snapshot", "catalog.lookup"})
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"first-private", "second-private"} {
		cookie = "session=" + secret
		raw, err := ops[1].Handle(context.Background(), []byte(`{"query":{"q":"blue"}}`))
		if err != nil {
			t.Fatal(err)
		}
		var response broker.Response
		json.Unmarshal(raw, &response)
		body, _ := base64.StdEncoding.DecodeString(response.Body)
		if strings.Contains(string(body), secret) {
			t.Fatal("credential escaped host")
		}
	}
	if _, err = ops[1].Handle(context.Background(), []byte(`{"query":{"q":"blue"}}`)); err == nil {
		t.Fatal("credential refresh reset budget")
	}
	if hits.Load() != 2 || adapter.HTTPReport().Calls["catalog.lookup"] != 2 || len(adapter.Evidence()) != 2 {
		t.Fatal("missing audit", adapter.HTTPReport())
	}
}
func TestHybridRejectsExtraAuthorityAndRequiresEvidence(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{}`) }))
	defer server.Close()
	for _, raw := range []string{`{"query":{"q":"x"},"url":"http://evil"}`, `{"query":{"q":"x"},"body":{}}`, `{} {}`} {
		a, _ := New(policy(), []broker.Rule{rule(server.URL)}, invoke, nil, record)
		ops, _ := a.Operations([]string{"browser.snapshot", "catalog.lookup"})
		if _, e := ops[1].Handle(context.Background(), []byte(raw)); e == nil {
			t.Fatal("extra authority accepted", raw)
		}
	}
	bad := rule(server.URL)
	bad.ID = "browser.snapshot"
	if _, e := New(policy(), []broker.Rule{bad}, invoke, nil, record); e == nil {
		t.Fatal("colliding HTTP authority")
	}
	a, _ := New(policy(), []broker.Rule{rule(server.URL)}, invoke, nil, func(broker.Audit) (string, error) { return "", errors.New("disk failed") })
	ops, _ := a.Operations([]string{"browser.snapshot", "catalog.lookup"})
	if _, e := ops[1].Handle(context.Background(), []byte(`{"query":{"q":"x"}}`)); e == nil {
		t.Fatal("HTTP success without evidence")
	}
	if _, e := a.Operations([]string{"catalog.lookup"}); e == nil {
		t.Fatal("HTTP-only became hybrid")
	}
}
func TestHybridCancellationJoinsUpstreamAndRecordsFailure(t *testing.T) {
	started, ended := make(chan struct{}), make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { close(started); <-r.Context().Done(); close(ended) }))
	defer server.Close()
	a, _ := New(policy(), []broker.Rule{rule(server.URL)}, invoke, nil, record)
	ops, _ := a.Operations([]string{"browser.snapshot", "catalog.lookup"})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	finished := make(chan error, 1)
	go func() { _, err := ops[1].Handle(ctx, []byte(`{"query":{"q":"x"}}`)); finished <- err }()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("request never started")
	}
	cancel()
	select {
	case err := <-finished:
		if err == nil {
			t.Fatal("canceled request succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("request did not join")
	}
	select {
	case <-ended:
	case <-time.After(time.Second):
		t.Fatal("upstream survived cancellation")
	}
	if len(a.HTTPReport().Events) == 0 || len(a.Evidence()) == 0 {
		t.Fatal("cancellation lost provenance")
	}
}
