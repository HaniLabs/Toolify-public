package nativebroker

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func TestUnixBrokerHostAndCapabilityBoundaries(t *testing.T) {
	s, err := StartUnix(context.Background(), []Operation{{ID: "device.read", ReadOnly: true, MaxCalls: 1, Handle: func(context.Context, json.RawMessage) (json.RawMessage, error) { return json.RawMessage("{}"), nil }}})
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
		host, token string
		status      int
	}{
		{"other-host", s.Token, 404},
		{"workflow-broker", "wrong", 401},
		{"workflow-broker", s.Token, 200},
		{"workflow-broker", s.Token, 403},
	} {
		req, _ := http.NewRequest("POST", s.URL+"/v1/call", strings.NewReader(`{"operation":"device.read","arguments":{}}`))
		req.Host = check.host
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
	if s.Report().Calls["device.read"] != 1 {
		t.Fatal(s.Report())
	}
}
