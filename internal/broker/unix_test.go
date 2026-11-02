package broker

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestUnixBrokerKeepsAuthorityAndRemovesSocket(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("{}")) }))
	defer upstream.Close()
	rule := testRule(upstream.URL + "/lookup")
	rule.MaxCalls = 1
	s, err := Start(context.Background(), Options{UnixSocket: true, Rules: []Rule{rule}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	socket := s.Socket
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: time.Second}
	for _, check := range []struct {
		token, body string
		status      int
	}{
		{"wrong", `{"operation":"lookup","query":{"q":"blue"}}`, 401},
		{s.Token, `{"operation":"missing","query":{"q":"blue"}}`, 403},
		{s.Token, `{"operation":"lookup","query":{"q":"blue"}}`, 200},
		{s.Token, `{"operation":"lookup","query":{"q":"blue"}}`, 429},
	} {
		req, _ := http.NewRequest("POST", s.URL+"/v1/request", strings.NewReader(check.body))
		req.Header.Set("Authorization", "Bearer "+check.token)
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != check.status {
			t.Fatalf("status=%d wanted=%d", res.StatusCode, check.status)
		}
	}
	s.Close()
	if _, err := os.Stat(socket); !os.IsNotExist(err) {
		t.Fatal("socket retained", err)
	}
	if s.Report().Calls["lookup"] != 1 {
		t.Fatal(s.Report())
	}
}
