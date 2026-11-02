package android

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
)

// HTTPProxy configures Android's app-dependent system HTTP proxy preference.
// It is not a VPN, traffic containment, proxy credential or interception API.
type HTTPProxy struct {
	Kind    string `json:"kind"`
	Address string `json:"address,omitempty"`
}

func (p *HTTPProxy) UnmarshalJSON(b []byte) error {
	type plain HTTPProxy
	var v plain
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&v) != nil {
		return errors.New("Android HTTP proxy accepts only kind and address")
	}
	*p = HTTPProxy(v)
	return p.Validate()
}
func (p *HTTPProxy) Validate() error {
	if p == nil {
		return nil
	}
	if p.Kind == "direct" && p.Address == "" {
		return nil
	}
	a, e := netip.ParseAddrPort(p.Address)
	if p.Kind != "http" || e != nil || !a.Addr().Is4() || a.Port() == 0 || a.Addr().IsUnspecified() || a.Addr().IsMulticast() || p.Address != a.String() || a.Addr().String() == "255.255.255.255" {
		return errors.New("Android HTTP proxy requires direct without address or http with canonical unicast IPv4:port; no credentials, PAC or bypass")
	}
	return nil
}
func (p *HTTPProxy) Binding() string {
	if p == nil {
		return ""
	}
	if p.Kind == "direct" {
		return "direct"
	}
	return "http://" + p.Address
}
func StartConfigured(ctx context.Context, python, bridge, state, pkg, apk, digest string, proxy *HTTPProxy) (*Client, error) {
	if err := proxy.Validate(); err != nil {
		return nil, err
	}
	args := []string{state, pkg}
	if apk != "" {
		args = append(args, apk, digest)
	}
	config := map[string]any{"start": true}
	if proxy != nil {
		config["http_proxy"] = proxy
	}
	return startConfigured(ctx, python, bridge, config, args...)
}
