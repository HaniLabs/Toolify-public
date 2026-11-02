package broker

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestScopedCookieURLApplicability(t *testing.T) {
	now := time.Now()
	cookies := []Cookie{{Name: "root", Value: "root-secret", Domain: "api.example.test", Path: "/"}, {Name: "sid", Value: "api-secret", Domain: ".example.test", Path: "/api", Secure: true}, {Name: "sid", Value: "private-secret", Domain: "api.example.test", Path: "/api/private", Secure: true}, {Name: "expired", Value: "expired-secret", Domain: "api.example.test", Path: "/", Expires: now.Add(-time.Second)}}
	for _, tc := range []struct{ path, want string }{{"/", "root=root-secret"}, {"/api", "sid=api-secret; root=root-secret"}, {"/apix", "root=root-secret"}, {"/api/private/read?q=x", "sid=private-secret; sid=api-secret; root=root-secret"}, {"/api/private-other", "sid=api-secret; root=root-secret"}, {"/api%2Fprivate", "root=root-secret"}} {
		header, e := CookieHeader("https://api.example.test", "https://api.example.test"+tc.path, cookies, now)
		if e != nil || header != tc.want {
			t.Fatal(tc.path, header, e)
		}
	}
	for _, target := range []string{"https://other.example.test/api", "http://api.example.test/api", "https://api.example.test:8443/api", "https://user:pass@api.example.test/api"} {
		if _, e := CookieHeader("https://api.example.test", target, cookies, now); e == nil {
			t.Fatal("origin escaped", target)
		}
	}
	secure := []Cookie{{Name: "sid", Value: "private", Domain: "127.0.0.1", Path: "/", Secure: true}}
	if _, e := CookieHeader("http://127.0.0.1", "http://127.0.0.1/", secure, now); e == nil {
		t.Fatal("secure cookie sent over HTTP")
	}
	for _, mutate := range []func(*Cookie){func(c *Cookie) { c.Name = "bad name" }, func(c *Cookie) { c.Value = "a;injection=b" }, func(c *Cookie) { c.Domain = "elsewhere.test" }, func(c *Cookie) { c.Domain = "example.test" }, func(c *Cookie) { c.Path = "api" }, func(c *Cookie) { c.Path = "/\tbad" }} {
		bad := append([]Cookie(nil), cookies...)
		mutate(&bad[0])
		if e := ValidateCookies("https://api.example.test", bad); e == nil {
			t.Fatal("bad metadata accepted")
		}
	}
	if e := ValidateCookies("https://api.example.test", append(cookies, cookies[0])); e == nil {
		t.Fatal("ambiguous duplicate accepted")
	}
}

func TestScopedBrokerPathIsolationAndEchoRedaction(t *testing.T) {
	got := make(chan string, 4)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- r.URL.Path + " " + r.Header.Get("Cookie")
		w.Header().Set("Content-Type", "text/root-secret")
		fmt.Fprint(w, "root-secret api-secret private-secret")
	}))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)
	cookies := []Cookie{{Name: "root", Value: "root-secret", Domain: u.Hostname(), Path: "/"}, {Name: "sid", Value: "api-secret", Domain: u.Hostname(), Path: "/api"}, {Name: "sid", Value: "private-secret", Domain: u.Hostname(), Path: "/api/private"}}
	rules := []Rule{}
	for i, path := range []string{"/api/private/read", "/apix", "/public"} {
		r := testRule(upstream.URL + path)
		r.ID = fmt.Sprint("read", i)
		r.Auth = i < 2
		rules = append(rules, r)
	}
	s, e := Start(context.Background(), Options{Rules: rules, Cookies: cookies, CredentialOrigin: upstream.URL, CredentialExpires: time.Now().Add(time.Minute)})
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	cookies[0].Value = "mutated-caller-value"
	wants := []string{"/api/private/read sid=private-secret; sid=api-secret; root=root-secret", "/apix root=root-secret", "/public "}
	for i, want := range wants {
		status, raw := request(t, s, fmt.Sprintf(`{"operation":"read%d","query":{"q":"blue"}}`, i), s.Token)
		if status != 200 {
			t.Fatal(status, string(raw))
		}
		if actual := <-got; actual != want {
			t.Fatal(actual, want)
		}
		var result Response
		json.Unmarshal(raw, &result)
		body, _ := base64.StdEncoding.DecodeString(result.Body)
		if strings.Contains(string(body), "secret") || strings.Contains(result.ContentType, "secret") {
			t.Fatal("credential echo exposed")
		}
	}
	for _, mode := range []string{"legacy", "bearer", "missing-expiry", "foreign-origin", "unmatched-path"} {
		o := Options{Rules: rules[:1], Cookies: []Cookie{{Name: "x", Value: "value", Domain: u.Hostname(), Path: "/"}}, CredentialOrigin: upstream.URL, CredentialExpires: time.Now().Add(time.Minute)}
		switch mode {
		case "legacy":
			o.Cookie = "x=legacy"
		case "bearer":
			o.Bearer = "valid-private-bearer-token"
		case "missing-expiry":
			o.CredentialExpires = time.Time{}
		case "foreign-origin":
			o.CredentialOrigin = "https://foreign.test"
		case "unmatched-path":
			o.Cookies[0].Path = "/elsewhere"
		}
		if gate, e := Start(context.Background(), o); e == nil {
			gate.Close()
			t.Fatal("invalid scoped credential accepted", mode)
		}
	}
}

func TestScopedCookieExpiryStopsTransmissionAndInflightResponse(t *testing.T) {
	for _, during := range []bool{false, true} {
		t.Run(fmt.Sprint(during), func(t *testing.T) {
			var hits atomic.Int32
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				w.WriteHeader(200)
				w.(http.Flusher).Flush()
				<-r.Context().Done()
			}))
			defer upstream.Close()
			u, _ := url.Parse(upstream.URL)
			r := testRule(upstream.URL + "/api")
			r.Auth = true
			ttl := 50 * time.Millisecond
			if during {
				ttl = 300 * time.Millisecond
			}
			gate, e := Start(context.Background(), Options{Rules: []Rule{r}, Cookies: []Cookie{{Name: "sid", Value: "secret", Domain: u.Hostname(), Path: "/"}}, CredentialOrigin: upstream.URL, CredentialExpires: time.Now().Add(ttl)})
			if e != nil {
				t.Fatal(e)
			}
			defer gate.Close()
			if !during {
				time.Sleep(80 * time.Millisecond)
			}
			status, _ := request(t, gate, `{"operation":"lookup","query":{"q":"blue"}}`, gate.Token)
			if status != 401 || !gate.Report().NeedsSignIn || (during && hits.Load() != 1) || (!during && hits.Load() != 0) {
				t.Fatal(status, hits.Load(), gate.Report())
			}
		})
	}
}

func TestScopedCookieScrubEncodings(t *testing.T) {
	secret := "a<&special+token/="
	quoted, _ := json.Marshal(secret)
	text := secret + " " + url.QueryEscape(secret) + " " + base64.StdEncoding.EncodeToString([]byte(secret)) + " " + string(quoted)
	scrubbed := ScrubCookies(text, []Cookie{{Name: "sid", Value: secret}})
	if strings.Count(scrubbed, "[REDACTED]") != 4 {
		t.Fatal("known credential forms retained", scrubbed)
	}
}
