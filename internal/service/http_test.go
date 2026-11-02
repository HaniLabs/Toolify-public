package service

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHTTPAuthorizationAndArguments(t *testing.T) {
	s, _ := New(t.TempDir(), "go", "cua")
	handler := s.Handler(map[string]string{"owner-token": "owner"})
	request := func(token, body string) int {
		r := httptest.NewRequest("POST", "/v1/call", bytes.NewBufferString(body))
		r.Host = "127.0.0.1:7317"
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w.Code
	}
	if request("wrong", `{"operation":"capabilities","arguments":{}}`) != http.StatusUnauthorized {
		t.Fatal("token bypass")
	}
	if request("owner-token", `{"operation":"capabilities","arguments":{}}`) != 200 {
		t.Fatal("authorized request failed")
	}
	if request("owner-token", `{"operation":"capabilities","arguments":{}} {}`) != 400 {
		t.Fatal("trailing JSON admitted")
	}
	if request("owner-token", `{"operation":"capabilities","arguments":{"input":{"sku":"12345","sku":"54321"}}}`) != 400 {
		t.Fatal("duplicate nested JSON input admitted")
	}
	for _, invalid := range []string{string([]byte{0xff}), `\ud800`, `\udc00`} {
		body := `{"operation":"capabilities","arguments":{"input":"` + invalid + `"}}`
		if request("owner-token", body) != http.StatusBadRequest {
			t.Fatal("invalid Unicode request admitted")
		}
	}
}
func TestReadPrincipalCannotCaptureOrMutate(t *testing.T) {
	s, _ := New(t.TempDir(), "go", "cua")
	s.state.Environments["env"] = Environment{ID: "env"}
	s.state.Accounts["a"] = Account{ID: "a", EnvironmentID: "env", Principals: []string{"reader"}}
	if _, e := s.Call(context.Background(), "reader", "capture.start", map[string]any{"account_id": "a"}); e == nil || e.Error() != "operation not granted to this principal" {
		t.Fatal("missing explicit grant", e)
	}
	if _, e := s.Call(context.Background(), "reader", "evidence.search", map[string]any{"account_id": "a"}); e != nil {
		t.Fatal(e)
	}
}
