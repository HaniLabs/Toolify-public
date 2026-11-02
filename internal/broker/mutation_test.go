package broker

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func writeRule(origin string) Rule {
	return Rule{ID: "reserve", URL: origin + "/submit", Method: "POST", Network: "loopback", Auth: true, MaxCalls: 1, MaxResponseBytes: 4096, Write: &WritePolicy{VerifyURL: origin + "/receipt", Fields: map[string]Parameter{"quantity": {Required: true, MaxBytes: 1, Pattern: "[1-3]"}}}}
}
func TestWriteLostResponseIndependentReceiptAndNoReplay(t *testing.T) {
	for _, visible := range []bool{true, false} {
		t.Run(map[bool]string{true: "confirmed", false: "uncertain"}[visible], func(t *testing.T) {
			var posts, gets, intents, records atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Accept-Language") != "fr-FR,fr;q=0.9" {
					t.Error("language missing from mutation or receipt request")
				}
				if r.Header.Get("Cookie") != "sid=secret" {
					t.Error("wrong session")
				}
				if r.Method == "POST" {
					if intents.Load() != 1 {
						t.Error("sent before durable intent")
					}
					posts.Add(1)
					if r.Header.Get("Idempotency-Key") != "key" {
						t.Error("missing key")
					}
					conn, _, _ := w.(http.Hijacker).Hijack()
					conn.Close()
					return
				}
				gets.Add(1)
				if !visible {
					w.WriteHeader(404)
					return
				}
				if r.URL.Query().Get("idempotency_key") != "key" {
					t.Error("wrong lookup")
				}
				json.NewEncoder(w).Encode(Receipt{Key: "key", Identity: "alice", Status: "committed", Fields: map[string]string{"quantity": "2"}})
			}))
			defer server.Close()
			rule := writeRule(server.URL)
			rule.Languages = []string{"fr-FR", "fr"}
			grant := &Grant{Operation: "reserve", Key: "key", Identity: "alice", Fields: map[string]string{"quantity": "2"}, BeforeSend: func(context.Context) error { intents.Add(1); return nil }, Record: func(Receipt) error { records.Add(1); return nil }}
			gate, err := Start(context.Background(), Options{Rules: []Rule{rule}, Cookie: "sid=secret", CredentialOrigin: server.URL, Grant: grant})
			if err != nil {
				t.Fatal(err)
			}
			defer gate.Close()
			status, _ := request(t, gate, `{"operation":"reserve","body":{"quantity":"3"}}`, gate.Token)
			if status != 403 || posts.Load() != 0 {
				t.Fatal("changed request admitted")
			}
			status, _ = request(t, gate, `{"operation":"reserve","body":{"quantity":"2"}}`, gate.Token)
			if visible && status != 200 || !visible && status != 502 {
				t.Fatal(status)
			}
			status, _ = request(t, gate, `{"operation":"reserve","body":{"quantity":"2"}}`, gate.Token)
			if status != 409 || posts.Load() != 1 || gets.Load() != 1 || intents.Load() != 1 || visible && records.Load() != 1 || !visible && records.Load() != 0 {
				t.Fatal("replayed or false confirmation", posts.Load(), gets.Load(), records.Load())
			}
		})
	}
}
func TestWriteGrantAndReceiptFailClosed(t *testing.T) {
	var posts atomic.Int32
	receipt := Receipt{Key: "key", Identity: "bob", Status: "committed", Fields: map[string]string{"quantity": "2"}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			posts.Add(1)
		}
		json.NewEncoder(w).Encode(receipt)
	}))
	defer server.Close()
	rule := writeRule(server.URL)
	if _, err := Start(context.Background(), Options{Rules: []Rule{rule}, Cookie: "secret", CredentialOrigin: server.URL}); err == nil {
		t.Fatal("missing approval allowed")
	}
	grant := &Grant{Operation: "reserve", Key: "key", Identity: "alice", Fields: map[string]string{"quantity": "2"}, BeforeSend: func(context.Context) error { return errors.New("disk failed") }, Record: func(Receipt) error { return nil }}
	gate, err := Start(context.Background(), Options{Rules: []Rule{rule}, Cookie: "secret", CredentialOrigin: server.URL, Grant: grant})
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Close()
	status, _ := request(t, gate, `{"operation":"reserve","body":{"quantity":"2"}}`, gate.Token)
	if status != 409 || posts.Load() != 0 {
		t.Fatal("failed persistence sent POST")
	}
	for _, bad := range []Receipt{receipt, {Key: "other", Identity: "alice", Status: "committed", Fields: grant.Fields}, {Key: "key", Identity: "alice", Status: "pending", Fields: grant.Fields}, {Key: "key", Identity: "alice", Status: "committed", Fields: map[string]string{"quantity": "3"}}} {
		receipt = bad
		if _, err := Verify(context.Background(), rule, *grant, "secret"); err == nil {
			t.Fatal("wrong receipt accepted", bad)
		}
	}
}
