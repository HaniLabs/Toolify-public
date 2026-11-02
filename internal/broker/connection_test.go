package broker

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestReadAuditReportsVerifiedConnection(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, `{"ok":true}`) }))
	defer upstream.Close()
	rule := testRule(upstream.URL + "/lookup")
	s, e := Start(context.Background(), Options{Rules: []Rule{rule}})
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	roots := x509.NewCertPool()
	roots.AddCert(upstream.Certificate())
	s.clients[rule.ID].Transport.(*http.Transport).TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	status, _ := request(t, s, `{"operation":"lookup","query":{"q":"private"}}`, s.Token)
	if status != 200 {
		t.Fatal(status)
	}
	events := s.Report().Events
	conn := events[0].Connection
	if len(events) != 1 || events[0].Network != "loopback" || conn == nil || !conn.TLSVerified || !strings.HasPrefix(conn.RemoteAddress, "127.0.0.1:") || conn.TLSVersion == "" || conn.Reused {
		t.Fatal(events)
	}
	if strings.Contains(events[0].URL, "private") {
		t.Fatal("query leaked into audit")
	}
}
func TestReadAuditNeverClaimsUnverifiedTLS(t *testing.T) {
	for _, secure := range []bool{false, true} {
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") })
		upstream := httptest.NewUnstartedServer(handler)
		if secure {
			upstream.StartTLS()
		} else {
			upstream.Start()
		}
		rule := testRule(upstream.URL + "/lookup")
		s, e := Start(context.Background(), Options{Rules: []Rule{rule}})
		if e != nil {
			t.Fatal(e)
		}
		status, _ := request(t, s, `{"operation":"lookup","query":{"q":"blue"}}`, s.Token)
		event := s.Report().Events[0]
		if event.Connection == nil || event.Connection.TLSVerified {
			t.Fatal("false TLS proof", event)
		}
		if secure && (status != 502 || event.Error != "upstream transport failed") {
			t.Fatal("untrusted cert accepted", status, event)
		}
		if !secure && (status != 200 || event.Connection.TLSVersion != "") {
			t.Fatal("HTTP mistaken for TLS", event)
		}
		s.Close()
		upstream.Close()
	}
}
