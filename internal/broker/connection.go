package broker

import (
	"crypto/tls"
	"net/http"
	"net/http/httptrace"
	"sync"
)

// Connection records the connection actually selected for a read request. It is
// host observation, not a DNS inventory, provider identity or outcome guarantee.
// Request headers, query values and certificate contents are deliberately absent.
type Connection struct {
	Route                string `json:"route"`
	ProxyAddress         string `json:"proxy_address,omitempty"`
	RequestedDestination string `json:"requested_destination,omitempty"`
	RemoteAddress        string `json:"remote_address,omitempty"`
	TLSVersion           string `json:"tls_version,omitempty"`
	ServerName           string `json:"server_name,omitempty"`
	TLSVerified          bool   `json:"tls_verified"`
	Reused               bool   `json:"reused"`
}
type connectionObservation struct {
	mu    sync.Mutex
	value Connection
}

func observeConnection(req *http.Request) (*http.Request, *connectionObservation) {
	observation := &connectionObservation{}
	trace := &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			observation.mu.Lock()
			defer observation.mu.Unlock()
			observation.value.RemoteAddress = info.Conn.RemoteAddr().String()
			observation.value.Route = "direct"
			conn := info.Conn
			if tlsConn, ok := conn.(*tls.Conn); ok {
				conn = tlsConn.NetConn()
			}
			if routed, ok := conn.(*routedConnection); ok {
				observation.value.Route = "socks5"
				observation.value.ProxyAddress = routed.proxy
				observation.value.RequestedDestination = routed.destination
			}
			observation.value.Reused = info.Reused
		},
		TLSHandshakeDone: func(state tls.ConnectionState, err error) {
			observation.mu.Lock()
			defer observation.mu.Unlock()
			observation.value.TLSVersion = tls.VersionName(state.Version)
			observation.value.ServerName = state.ServerName
			observation.value.TLSVerified = err == nil && state.HandshakeComplete && len(state.VerifiedChains) > 0
		},
	}
	return req.WithContext(httptrace.WithClientTrace(req.Context(), trace)), observation
}
func (o *connectionObservation) snapshot() *Connection {
	o.mu.Lock()
	defer o.mu.Unlock()
	v := o.value
	return &v
}
