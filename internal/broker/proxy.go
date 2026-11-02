package broker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"time"

	"golang.org/x/net/proxy"
)

// Proxy selects only host-broker traffic. It never configures a Cua browser,
// operating-system route or ambient proxy environment variable.
type Proxy struct {
	Kind    string `json:"kind"`
	Address string `json:"address"`
}

func (p *Proxy) UnmarshalJSON(b []byte) error {
	type plain Proxy
	var value plain
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&value); err != nil {
		return errors.New("HTTP proxy accepts only kind and literal address; proxy credentials are unsupported")
	}
	*p = Proxy(value)
	return p.Validate()
}
func (p *Proxy) Validate() error {
	if p == nil {
		return nil
	}
	a, err := netip.ParseAddrPort(p.Address)
	if p.Kind != "socks5" || err != nil || a.Port() == 0 || a.Addr().Zone() != "" || a.Addr().IsUnspecified() || a.Addr().IsMulticast() || p.Address != netip.AddrPortFrom(a.Addr().Unmap(), a.Port()).String() {
		return errors.New("HTTP proxy requires socks5 and a canonical literal IP:port; no URL, DNS name, credentials or bypass")
	}
	return nil
}

type routedConnection struct {
	net.Conn
	destination string
	proxy       string
}

// Destination resolution/policy validation happens before this call. SOCKS
// receives the selected IP, never a hostname that it could resolve differently.
func dialRoute(ctx context.Context, selected string, route *Proxy) (net.Conn, error) {
	if err := route.Validate(); err != nil {
		return nil, err
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	if route == nil {
		return dialer.DialContext(ctx, "tcp", selected)
	}
	d, err := proxy.SOCKS5("tcp", route.Address, nil, dialer)
	if err != nil {
		return nil, errors.New("cannot configure SOCKS5 route")
	}
	cd, ok := d.(proxy.ContextDialer)
	if !ok {
		return nil, errors.New("SOCKS5 route cannot honor cancellation")
	}
	// This bounds negotiation too, including proxies that accept TCP but stall.
	dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	c, err := cd.DialContext(dialCtx, "tcp", selected)
	if err != nil {
		return nil, errors.New("selected SOCKS5 route unavailable; direct fallback refused")
	}
	return &routedConnection{Conn: c, destination: selected, proxy: route.Address}, nil
}
