package broker

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A controlled test forwarder accepts only literal IPv4 requests to one exact
// fixture listener. It records negotiation separately from destination requests.
func socksFixture(t *testing.T, target string, stall bool) (*Proxy, *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	count := new(atomic.Int32)
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			count.Add(1)
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(3 * time.Second))
				if stall {
					io.Copy(io.Discard, c)
					return
				}
				var greeting [3]byte
				if _, err := io.ReadFull(c, greeting[:]); err != nil || greeting != [3]byte{5, 1, 0} {
					return
				}
				c.Write([]byte{5, 0})
				var req [10]byte
				if _, err := io.ReadFull(c, req[:]); err != nil || req[0] != 5 || req[1] != 1 || req[2] != 0 || req[3] != 1 {
					return
				}
				port := int(binary.BigEndian.Uint16(req[8:]))
				addr := net.JoinHostPort(net.IP(req[4:8]).String(), fmtPort(port))
				if addr != target {
					c.Write([]byte{5, 2, 0, 1, 0, 0, 0, 0, 0, 0})
					return
				}
				up, err := net.DialTimeout("tcp", addr, time.Second)
				if err != nil {
					return
				}
				defer up.Close()
				c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
				done := make(chan struct{})
				go func() { io.Copy(c, up); close(done) }()
				io.Copy(up, c)
				up.Close()
				<-done
			}()
		}
	}()
	return &Proxy{Kind: "socks5", Address: ln.Addr().String()}, count
}
func fmtPort(port int) string { return strconv.Itoa(port) }

func TestSelectedProxyPreservesTLSAndConnectionAttribution(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("ALL_PROXY", "socks5://127.0.0.1:1")
	t.Setenv("NO_PROXY", "*")
	var requests atomic.Int32
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests.Add(1); w.Write([]byte("ok")) }))
	defer target.Close()
	route, count := socksFixture(t, strings.TrimPrefix(target.URL, "https://"), false)
	rule := testRule(target.URL + "/read")
	rule.Proxy = route
	tr := transport(rule)
	tr.TLSClientConfig = target.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr}
	req, _ := http.NewRequest("GET", rule.URL, nil)
	req, observation := observeConnection(req)
	response, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	c := observation.snapshot()
	if count.Load() != 1 || requests.Load() != 1 || !c.TLSVerified || c.Route != "socks5" || c.RemoteAddress != route.Address || c.ProxyAddress != route.Address || c.RequestedDestination != strings.TrimPrefix(target.URL, "https://") {
		t.Fatal(c, count.Load(), requests.Load())
	}
	// An established proxy tunnel never disables the provider certificate check.
	tr.TLSClientConfig.ServerName = "wrong.invalid"
	if response, err = client.Get(rule.URL); err == nil {
		response.Body.Close()
		t.Fatal("proxy bypassed TLS identity")
	}
	if requests.Load() != 1 {
		t.Fatal("unverified TLS delivered HTTP request")
	}
}
func TestProxyNoFallbackAndPublicPolicy(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer target.Close()
	closed, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := closed.Addr().String()
	closed.Close()
	rule := testRule(target.URL + "/read")
	rule.Proxy = &Proxy{Kind: "socks5", Address: address}
	client := &http.Client{Transport: transport(rule), Timeout: time.Second}
	defer client.CloseIdleConnections()
	if response, err := client.Get(rule.URL); err == nil {
		response.Body.Close()
		t.Fatal("unavailable proxy fell back to direct")
	}
	if hits.Load() != 0 {
		t.Fatal("destination reached on fallback")
	}
	route, count := socksFixture(t, strings.TrimPrefix(target.URL, "http://"), false)
	rule.Proxy = route
	rule.Network = "public"
	tr := transport(rule)
	defer tr.CloseIdleConnections()
	if conn, err := tr.DialContext(context.Background(), "tcp", strings.TrimPrefix(target.URL, "http://")); err == nil {
		conn.Close()
		t.Fatal("private target admitted by public policy")
	}
	if count.Load() != 0 {
		t.Fatal("private target reached proxy")
	}
}
func TestProxyCancellationAndConfiguration(t *testing.T) {
	route, _ := socksFixture(t, "127.0.0.1:12345", true)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	if c, err := dialRoute(ctx, "127.0.0.1:12345", route); err == nil {
		c.Close()
		t.Fatal("stalled negotiation accepted")
	}
	if time.Since(start) > time.Second {
		t.Fatal("proxy negotiation ignored cancellation")
	}
	for _, raw := range []string{`{"kind":"http","address":"127.0.0.1:1080"}`, `{"kind":"socks5","address":"localhost:1080"}`, `{"kind":"socks5","address":"0.0.0.0:1080"}`, `{"kind":"socks5","address":"127.0.0.1:0"}`, `{"kind":"socks5","address":"127.0.0.1:1080","password":"secret"}`} {
		var p Proxy
		if json.Unmarshal([]byte(raw), &p) == nil {
			t.Fatal("invalid proxy accepted", raw)
		}
	}
}
func TestBearerAndCookieIdentityUseSelectedProxy(t *testing.T) {
	got := make(chan string, 2)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- r.Header.Get("Authorization") + r.Header.Get("Cookie")
		w.Write([]byte(`{"identity":"alice"}`))
	}))
	defer target.Close()
	route, count := socksFixture(t, strings.TrimPrefix(target.URL, "http://"), false)
	rule := testRule(target.URL + "/identity")
	rule.Proxy = route
	rule.Query = nil
	if identity, err := VerifyBearer(context.Background(), rule, "test-random-bearer-value"); err != nil || identity != "alice" {
		t.Fatal(identity, err)
	}
	if identity, err := VerifyCookie(context.Background(), rule, "session=fixture"); err != nil || identity != "alice" {
		t.Fatal(identity, err)
	}
	if count.Load() != 2 || len(got) != 2 || <-got != "Bearer test-random-bearer-value" || <-got != "session=fixture" {
		t.Fatal("identity bypassed route")
	}
}
