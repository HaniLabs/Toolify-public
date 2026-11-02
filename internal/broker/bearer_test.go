package broker

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestBearerOriginInjectionAndEchoScrubbing(t *testing.T) {
	secret := "fixture-private-bearer-token-123456"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "" {
			t.Error("cookie mixed into bearer request")
		}
		if r.URL.Path == "/plain" {
			if r.Header.Get("Authorization") != "" {
				t.Error("credential sent to unauthenticated operation")
			}
			fmt.Fprint(w, `{"ok":true}`)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+secret {
			t.Error("incorrect bearer header")
		}
		w.Header().Set("Content-Type", "text/"+secret)
		fmt.Fprint(w, secret+" "+base64.StdEncoding.EncodeToString([]byte(secret)))
	}))
	defer upstream.Close()
	rule := testRule(upstream.URL + "/key")
	rule.Auth = true
	plain := testRule(upstream.URL + "/plain")
	plain.ID = "plain"
	for _, options := range []Options{{Rules: []Rule{rule}, Bearer: secret, CredentialExpires: time.Now().Add(time.Hour), CredentialOrigin: "https://wrong.test"}, {Rules: []Rule{rule}, Bearer: secret, Cookie: "sid=mixed", CredentialOrigin: upstream.URL}, {Rules: []Rule{rule}, Bearer: "secret\r\ninjection", CredentialOrigin: upstream.URL}} {
		if g, err := Start(context.Background(), options); err == nil {
			g.Close()
			t.Fatal("invalid bearer admitted")
		}
	}
	gate, err := Start(context.Background(), Options{Rules: []Rule{rule, plain}, Bearer: secret, CredentialExpires: time.Now().Add(time.Hour), CredentialOrigin: upstream.URL})
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Close()
	for _, op := range []string{"lookup", "plain"} {
		status, raw := request(t, gate, `{"operation":"`+op+`","query":{"q":"blue"}}`, gate.Token)
		var result Response
		if status != 200 || json.Unmarshal(raw, &result) != nil {
			t.Fatal(status, string(raw))
		}
		body, _ := base64.StdEncoding.DecodeString(result.Body)
		if strings.Contains(string(body), secret) || strings.Contains(string(body), base64.StdEncoding.EncodeToString([]byte(secret))) || strings.Contains(result.ContentType, secret) {
			t.Fatal("credential echo leaked")
		}
	}
}

func TestBearerIdentityRedirectAndMalformedBody(t *testing.T) {
	hits := 0
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++; fmt.Fprint(w, `{"identity":"alice"}`) }))
	defer target.Close()
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
		case "/valid":
			fmt.Fprint(w, `{"identity":"alice"}`)
		case "/large":
			fmt.Fprint(w, strings.Repeat("x", 65537))
		default:
			fmt.Fprint(w, `{"identity":"alice"} {}`)
		}
	}))
	defer source.Close()
	for _, path := range []string{"/redirect", "/large", "/trailing", "/valid"} {
		rule := testRule(source.URL + path)
		rule.Query = nil
		identity, err := VerifyBearer(context.Background(), rule, "fixture-private-bearer-token-123456")
		if path == "/valid" {
			if err != nil || identity != "alice" {
				t.Fatal(identity, err)
			}
		} else if err == nil {
			t.Fatal("invalid identity accepted", path)
		}
	}
	if hits != 0 {
		t.Fatal("identity redirected credential")
	}
	rule := testRule(source.URL + "/valid")
	rule.Query = nil
	rule.Network = "public"
	if _, err := VerifyBearer(context.Background(), rule, "fixture-private-bearer-token-123456"); err == nil {
		t.Fatal("public plain HTTP identity accepted")
	}
}

func TestBearerExpiryStopsNewAndInFlightReads(t *testing.T) {
	for _, during := range []bool{false, true} {
		t.Run(fmt.Sprint(during), func(t *testing.T) {
			entered := make(chan struct{}, 1)
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				entered <- struct{}{}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(200)
				w.(http.Flusher).Flush()
				<-r.Context().Done()
			}))
			defer upstream.Close()
			rule := testRule(upstream.URL + "/read")
			rule.Auth = true
			ttl := 50 * time.Millisecond
			if during {
				ttl = 500 * time.Millisecond
			}
			gate, err := Start(context.Background(), Options{Rules: []Rule{rule}, Bearer: "fixture-private-bearer-token-123456", CredentialOrigin: upstream.URL, CredentialExpires: time.Now().Add(ttl)})
			if err != nil {
				t.Fatal(err)
			}
			defer gate.Close()
			if !during {
				time.Sleep(80 * time.Millisecond)
			}
			status, _ := request(t, gate, `{"operation":"lookup","query":{"q":"blue"}}`, gate.Token)
			if status != 401 || !gate.Report().NeedsSignIn {
				t.Fatal("expired bearer read accepted", status, gate.Report())
			}
			if during && len(entered) != 1 {
				t.Fatal("in-flight case did not reach server")
			}
			if !during && len(entered) != 0 {
				t.Fatal("expired key was transmitted")
			}
		})
	}
}

func TestBearerDeclaredIdentityPathAndAmbiguousResponses(t *testing.T) {
	for _, body := range []string{
		`{"identity":"decoy","user":{"subject":"alice"}}`,
		`{"identity":"alice"}`,
		`{"user":{"subject":123}}`,
		`{"user":[{"subject":"alice"}]}`,
		`{"user":{"subject":"alice","subject":"bob"}}`,
		`{"user":{"subject":"bob","\u0073ubject":"alice"}}`,
		`{"user":{"subject":"alice"}} {}`,
	} {
		t.Run(body, func(t *testing.T) {
			provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer fixture-private-bearer-token-123456" {
					t.Error("credential missing")
				}
				fmt.Fprint(w, body)
			}))
			defer provider.Close()
			rule := testRule(provider.URL + "/identity")
			rule.Query = nil
			identity, err := VerifyBearerAt(context.Background(), rule, "fixture-private-bearer-token-123456", []string{"user", "subject"})
			if strings.Contains(body, "decoy") {
				if err != nil || identity != "alice" {
					t.Fatal(identity, err)
				}
			} else if err == nil {
				t.Fatal("ambiguous/missing/non-string identity accepted", identity)
			}
		})
	}
	for _, claim := range [][]string{nil, {}, {""}, {strings.Repeat("a", 129)}, {"user\n"}, {"a", "b", "c", "d", "e", "f", "g", "h", "i"}} {
		if ValidIdentityClaim(claim) {
			t.Fatal("invalid claim accepted", claim)
		}
	}
}
