package broker

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func testRule(url string) Rule {
	return Rule{ID: "lookup", URL: url, Method: "GET", Network: "loopback", ReadOnly: true, MaxCalls: 3, MaxResponseBytes: 1024, Query: map[string]Parameter{"q": {Required: true, MaxBytes: 12, Pattern: "[a-z]+"}}}
}
func request(t *testing.T, s *Server, body, token string) (int, []byte) {
	t.Helper()
	r, _ := http.NewRequest("POST", s.URL+"/v1/request", strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+token)
	resp, e := http.DefaultClient.Do(r)
	if e != nil {
		t.Fatal(e)
	}
	defer resp.Body.Close()
	b, e := io.ReadAll(resp.Body)
	if e != nil {
		t.Fatal(e)
	}
	return resp.StatusCode, b
}
func TestAuthorityCredentialIsolationAndBudgets(t *testing.T) {
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Method != "GET" || r.URL.Path != "/catalog" || r.URL.Query().Get("q") != "blue" || r.Header.Get("Cookie") != "sid=opaque-secret" {
			t.Errorf("unexpected upstream request %s %s", r.Method, r.URL)
		}
		w.Header().Set("Set-Cookie", "sid=another-secret")
		w.Header().Set("Content-Type", "text/opaque-secret")
		io.WriteString(w, "result opaque-secret")
	}))
	defer upstream.Close()
	rule := testRule(upstream.URL + "/catalog")
	rule.Auth = true
	rule.MaxCalls = 1
	s, e := Start(context.Background(), Options{Rules: []Rule{rule}, Cookie: "sid=opaque-secret", CredentialOrigin: upstream.URL})
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	for _, input := range []string{`{"operation":"missing"}`, `{"operation":"lookup","query":{"q":"blue","url":"https://elsewhere/"}}`, `{"operation":"lookup","query":{"q":"a&other=b"}}`, `{"operation":"lookup"}`, `{"operation":"lookup","method":"DELETE","query":{"q":"blue"}}`, `{"operation":"lookup","query":{"q":"blue"}} {}`} {
		status, _ := request(t, s, input, s.Token)
		if status < 400 {
			t.Fatalf("admitted %s", input)
		}
	}
	status, _ := request(t, s, `{"operation":"lookup","query":{"q":"blue"}}`, "wrong")
	if status != 401 {
		t.Fatal(status)
	}
	status, raw := request(t, s, `{"operation":"lookup","query":{"q":"blue"}}`, s.Token)
	if status != 200 {
		t.Fatal(status, string(raw))
	}
	var result Response
	json.Unmarshal(raw, &result)
	decoded, _ := base64.StdEncoding.DecodeString(result.Body)
	if string(decoded) != "result [REDACTED]" || strings.Contains(string(raw), "secret") {
		t.Fatal(string(raw), string(decoded))
	}
	status, _ = request(t, s, `{"operation":"lookup","query":{"q":"blue"}}`, s.Token)
	if status != 429 || hits.Load() != 1 {
		t.Fatal(status, hits.Load())
	}
	s.Close()
	report := s.Report()
	b, _ := json.Marshal(report)
	if report.Calls["lookup"] != 1 || report.Denied != 8 || bytes.Contains(b, []byte("blue")) || bytes.Contains(b, []byte(s.Token)) {
		t.Fatal(string(b))
	}
}

func TestBrokerRejectsMalformedUnicodeBeforeUpstream(t *testing.T) {
	var hits atomic.Int32
	values := make(chan string, 3)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		values <- r.URL.Query().Get("q")
		io.WriteString(w, "ok")
	}))
	defer upstream.Close()
	rule := testRule(upstream.URL + "/catalog")
	rule.Query["q"] = Parameter{Required: true, MaxBytes: 64}
	s, err := Start(context.Background(), Options{Rules: []Rule{rule}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, value := range []string{string([]byte{0xff}), `\ud800`, `\udc00`} {
		body := `{"operation":"lookup","query":{"q":"` + value + `"}}`
		if status, _ := request(t, s, body, s.Token); status != http.StatusBadRequest {
			t.Fatalf("invalid Unicode returned %d", status)
		}
	}
	if hits.Load() != 0 {
		t.Fatal("malformed Unicode reached the upstream")
	}
	for _, tc := range []struct{ encoded, want string }{
		{`\ud83d\ude00`, "😀"},
		{`\ufffd`, "�"},
		{`\\ud800`, `\ud800`},
	} {
		body := `{"operation":"lookup","query":{"q":"` + tc.encoded + `"}}`
		if status, _ := request(t, s, body, s.Token); status != http.StatusOK {
			t.Fatalf("valid Unicode returned %d", status)
		}
		if got := <-values; got != tc.want {
			t.Fatalf("upstream received %q, want %q", got, tc.want)
		}
	}
	if status, _ := request(t, s, `{"operation":"lookup","query":{"q":"`+strings.Repeat("x", 16<<10)+`"}}`, s.Token); status != http.StatusBadRequest {
		t.Fatalf("oversized request returned %d", status)
	}
}
func TestRedirectBodyLimitAndNoAmbientCookie(t *testing.T) {
	var forbidden atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { forbidden.Add(1) }))
	defer other.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "" {
			t.Error("cookie sent to public operation")
		}
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, other.URL, 302)
		} else {
			io.WriteString(w, strings.Repeat("x", 200))
		}
	}))
	defer server.Close()
	for _, path := range []string{"/redirect", "/large"} {
		rule := testRule(server.URL + path)
		rule.MaxResponseBytes = 10
		s, e := Start(context.Background(), Options{Rules: []Rule{rule}, Cookie: "sid=secret", CredentialOrigin: server.URL})
		if e != nil {
			t.Fatal(e)
		}
		status, _ := request(t, s, `{"operation":"lookup","query":{"q":"blue"}}`, s.Token)
		s.Close()
		if status != 502 {
			t.Fatal(status)
		}
	}
	if forbidden.Load() != 0 {
		t.Fatal("redirect followed")
	}
}
func TestCancellationJoinsInflightRequests(t *testing.T) {
	entered := make(chan struct{})
	exited := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { close(entered); <-r.Context().Done(); close(exited) }))
	defer upstream.Close()
	s, e := Start(context.Background(), Options{Rules: []Rule{testRule(upstream.URL + "/slow")}})
	if e != nil {
		t.Fatal(e)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		r, _ := http.NewRequest("POST", s.URL+"/v1/request", strings.NewReader(`{"operation":"lookup","query":{"q":"blue"}}`))
		r.Header.Set("Authorization", "Bearer "+s.Token)
		res, _ := http.DefaultClient.Do(r)
		if res != nil {
			res.Body.Close()
		}
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("request never started")
	}
	s.Close()
	select {
	case <-exited:
	case <-time.After(time.Second):
		t.Fatal("upstream cancellation missing")
	}
	<-done
	if report := s.Report(); len(report.Events) != 1 || report.Events[0].Error != "upstream transport failed" {
		t.Fatal(report)
	}
}
func TestConcurrentCallsNeverExceedBudget(t *testing.T) {
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); io.WriteString(w, "ok") }))
	defer upstream.Close()
	rule := testRule(upstream.URL + "/catalog")
	rule.MaxCalls = 2
	s, e := Start(context.Background(), Options{Rules: []Rule{rule}})
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); request(t, s, `{"operation":"lookup","query":{"q":"blue"}}`, s.Token) }()
	}
	wg.Wait()
	s.Close()
	if hits.Load() != 2 || s.Report().Calls["lookup"] != 2 {
		t.Fatal(hits.Load(), s.Report())
	}
}
func TestPublicDestinationAndRuleValidation(t *testing.T) {
	for _, address := range []string{"127.0.0.1", "::1", "10.1.2.3", "::ffff:10.1.2.3", "169.254.169.254", "100.100.100.200", "192.0.2.1", "2001:db8::1", "fc00::1", "64:ff9b::a00:1", "198.18.0.1", "100::1", "100:0:0:1::1", "fec0::1", "5f00::1", "3fff::1", "192.88.99.2"} {
		if publicIP(netip.MustParseAddr(address)) {
			t.Fatal("private/reserved accepted", address)
		}
	}
	for _, address := range []string{"8.8.8.8", "2606:4700:4700::1111"} {
		if !publicIP(netip.MustParseAddr(address)) {
			t.Fatal("public refused", address)
		}
	}
	for _, mutate := range []func(*Rule){func(r *Rule) { r.Method = "POST" }, func(r *Rule) { r.ReadOnly = false }, func(r *Rule) { r.URL = "http://localhost/catalog" }, func(r *Rule) { r.URL += "?q=x" }, func(r *Rule) { r.Network = "public" }, func(r *Rule) { r.Network = "public"; r.URL = "https://127.0.0.1/catalog" }} {
		r := testRule("http://127.0.0.1:7320/catalog")
		mutate(&r)
		if Validate(r) == nil {
			t.Fatal("invalid rule accepted", r)
		}
	}
	r := testRule("https://localhost/catalog")
	r.Network = "public"
	s, e := Start(context.Background(), Options{Rules: []Rule{r}})
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	status, _ := request(t, s, `{"operation":"lookup","query":{"q":"blue"}}`, s.Token)
	if status != 502 {
		t.Fatal("private DNS target accepted", status)
	}
}

func TestAuditTruncationPreservesAuthenticationFailure(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "expired", 401) }))
	defer upstream.Close()
	rule := testRule(upstream.URL + "/catalog")
	rule.Auth = true
	s, e := Start(context.Background(), Options{Rules: []Rule{rule}, Cookie: "sid=secret", CredentialOrigin: upstream.URL})
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	for i := 0; i < 101; i++ {
		request(t, s, `{"operation":"missing"}`, s.Token)
	}
	status, _ := request(t, s, `{"operation":"lookup","query":{"q":"blue"}}`, s.Token)
	if status != 200 {
		t.Fatal(status)
	}
	s.Close()
	report := s.Report()
	if !report.NeedsSignIn || len(report.Events) != 100 || report.Omitted != 2 {
		t.Fatal(report)
	}
}

func TestLanguageHeaderIsHostConfiguredAndCannotBeOverridden(t *testing.T) {
	seen := ""
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Get("Accept-Language")
		io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()
	rule := testRule(upstream.URL + "/catalog")
	rule.Languages = []string{"fr-FR", "fr", "en"}
	s, e := Start(context.Background(), Options{Rules: []Rule{rule}})
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	status, _ := request(t, s, `{"operation":"lookup","query":{"q":"blue"},"headers":{"Accept-Language":"other"}}`, s.Token)
	if status != 400 || seen != "" {
		t.Fatal("caller header override accepted")
	}
	status, _ = request(t, s, `{"operation":"lookup","query":{"q":"blue"}}`, s.Token)
	if status != 200 || seen != "fr-FR,fr;q=0.9,en;q=0.8" {
		t.Fatal(status, seen)
	}
	rule.Languages = []string{"en\r\nCookie:secret"}
	if Validate(rule) == nil {
		t.Fatal("header injection accepted")
	}
}
