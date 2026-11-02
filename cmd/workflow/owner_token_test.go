package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/service"
)

func TestOwnerTokenCLIEndpointAndResponse(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Authorization") != "Bearer private-owner" {
			t.Error("missing auth")
		}
		var req service.Request
		if json.NewDecoder(r.Body).Decode(&req) != nil || req.Operation != "owner.token.rotate" || req.Arguments["expected_fingerprint"] != strings.Repeat("a", 64) {
			t.Error("wrong request")
		}
		json.NewEncoder(w).Encode(map[string]any{"result": service.OwnerTokenStatus{Fingerprint: strings.Repeat("b", 64), TokenFile: "/private/state/owner.token", FileMatches: true, Rotated: true}})
	}))
	defer server.Close()
	for _, endpoint := range []string{"https://127.0.0.1", "http://localhost:1234", "http://example.com", "http://user@127.0.0.1", "http://127.0.0.1/?token=x"} {
		if _, e := maintainOwnerToken(context.Background(), endpoint, "private-owner", strings.Repeat("a", 64), true); e == nil {
			t.Fatal("unsupported endpoint admitted")
		}
	}
	if _, e := maintainOwnerToken(context.Background(), server.URL, "private-owner", "", true); e == nil {
		t.Fatal("unguarded rotation")
	}
	raw, e := maintainOwnerToken(context.Background(), server.URL, "private-owner", strings.Repeat("a", 64), true)
	if e != nil || calls.Load() != 1 || strings.Contains(string(raw), "private-owner") {
		t.Fatal(string(raw), e, calls.Load())
	}
}
func TestOwnerTokenCLINoRedirectOrRetry(t *testing.T) {
	var forwarded, attempts atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { forwarded.Add(1) }))
	defer target.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer origin.Close()
	if _, e := maintainOwnerToken(context.Background(), origin.URL, "private-owner", strings.Repeat("a", 64), true); e == nil {
		t.Fatal("redirect accepted")
	}
	if attempts.Load() != 1 || forwarded.Load() != 0 {
		t.Fatal("redirect followed or rotation retried")
	}
}
