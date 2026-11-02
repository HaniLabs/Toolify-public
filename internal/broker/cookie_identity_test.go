package broker

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestScopedIdentityNestedClaimAndRefusals(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		status     int
		valid      bool
	}{
		{"valid", `{"user":{"subject":"alice"},"private":"not-returned"}`, 200, true},
		{"wrong-shape", `{"user":[{"subject":"alice"}]}`, 200, false},
		{"missing", `{"user":{}}`, 200, false},
		{"numeric", `{"user":{"subject":42}}`, 200, false},
		{"echo-secret", `{"user":{"subject":"opaque-session-token"}}`, 200, false},
		{"trailing", `{"user":{"subject":"alice"}} {}`, 200, false},
		{"redirect", `{"user":{"subject":"alice"}}`, 302, false},
		{"refused", `{"user":{"subject":"alice"}}`, 401, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Cookie") != "sid=opaque-session-token" {
					t.Error("identity used wrong cookies")
				}
				w.Header().Set("Location", "http://127.0.0.1:1/")
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.body)
			}))
			defer upstream.Close()
			u, _ := url.Parse(upstream.URL)
			rule := testRule(upstream.URL + "/identity")
			rule.Auth = true
			rule.Query = nil
			cookies := []Cookie{{Name: "sid", Value: "opaque-session-token", Domain: u.Hostname(), Path: "/"}, {Name: "other", Value: "unrelated-token", Domain: u.Hostname(), Path: "/elsewhere"}}
			identity, e := VerifyScopedCookie(context.Background(), rule, upstream.URL, cookies, time.Now().Add(time.Minute), []string{"user", "subject"})
			if tc.valid {
				if e != nil || identity != "alice" {
					t.Fatal(identity, e)
				}
			} else if e == nil || identity != "" || strings.Contains(e.Error(), "opaque-session-token") {
				t.Fatal("invalid identity accepted or leaked", identity, e)
			}
		})
	}
}

func TestScopedIdentityInvalidContractNeverDispatches(t *testing.T) {
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); fmt.Fprint(w, `{"identity":"alice"}`) }))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)
	for _, mode := range []string{"expired", "public-private-peer", "missing-auth", "claim-empty", "foreign-origin", "wrong-path"} {
		rule := testRule(upstream.URL + "/identity")
		rule.Auth = true
		rule.Query = nil
		origin := upstream.URL
		expires := time.Now().Add(time.Minute)
		claim := []string{"identity"}
		cookies := []Cookie{{Name: "sid", Value: "opaque-token", Domain: u.Hostname(), Path: "/"}}
		switch mode {
		case "expired":
			expires = time.Now().Add(-time.Second)
		case "public-private-peer":
			rule.Network = "public"
			rule.URL = strings.Replace(rule.URL, "http:", "https:", 1)
			origin = strings.Replace(origin, "http:", "https:", 1)
		case "missing-auth":
			rule.Auth = false
		case "claim-empty":
			claim = nil
		case "foreign-origin":
			origin = "https://elsewhere.test"
		case "wrong-path":
			cookies[0].Path = "/other"
		}
		if _, e := VerifyScopedCookie(context.Background(), rule, origin, cookies, expires, claim); e == nil {
			t.Fatal(mode)
		}
	}
	if hits.Load() != 0 {
		t.Fatal("invalid contract sent credentials")
	}
}

func TestIndividualCookieExpiryBoundsInflightRead(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)
	rule := testRule(upstream.URL + "/identity")
	rule.Auth = true
	cookies := []Cookie{{Name: "sid", Value: "opaque-token", Domain: u.Hostname(), Path: "/", Expires: time.Now().Add(300 * time.Millisecond)}}
	gate, e := Start(context.Background(), Options{Rules: []Rule{rule}, Cookies: cookies, CredentialOrigin: upstream.URL, CredentialExpires: time.Now().Add(time.Hour)})
	if e != nil {
		t.Fatal(e)
	}
	defer gate.Close()
	status, _ := request(t, gate, `{"operation":"lookup","query":{"q":"blue"}}`, gate.Token)
	if status != 401 || !gate.Report().NeedsSignIn {
		t.Fatal("individual cookie expiry not enforced", status)
	}
}
