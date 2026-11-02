package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/collector"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

// Explicit acknowledgement is required because this selected proxy refuses
// unselected origins and CONNECT; it can disrupt Android background networking.
type AndroidHTTPCapture struct {
	Origins                  []string `json:"origins"`
	EmulatorHostAlias        bool     `json:"emulator_host_alias"`
	DisruptiveProxyAssurance bool     `json:"disruptive_proxy_assurance"`
}

func (p *AndroidHTTPCapture) UnmarshalJSON(b []byte) error {
	type plain AndroidHTTPCapture
	var v plain
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if e := d.Decode(&v); e != nil {
		return errors.New("invalid Android HTTP capture fields")
	}
	*p = AndroidHTTPCapture(v)
	return nil
}

type HTTPObserverCheckpoint struct {
	Coordinator collector.HTTPProxyProcess  `json:"coordinator"`
	Helper      *collector.HTTPProxyProcess `json:"helper,omitempty"`
	Closed      bool                        `json:"closed"`
}

func androidHTTPCollectorConfig(env Environment) (collector.HTTPProxyConfig, error) {
	if env.AndroidHTTPCapture == nil {
		return collector.HTTPProxyConfig{}, nil
	}
	v := env.AndroidHTTPCapture
	if env.Kind != "android-emulator" || env.AndroidHTTPProxy == nil || env.AndroidHTTPProxy.Kind != "http" || !v.DisruptiveProxyAssurance {
		return collector.HTTPProxyConfig{}, errors.New("android_http_capture requires owned emulator HTTP proxy and disruptive_proxy_assurance=true")
	}
	addr, e := netip.ParseAddrPort(env.AndroidHTTPProxy.Address)
	if e != nil || addr.Addr().String() != "10.0.2.2" || addr.Port() < 1024 {
		return collector.HTTPProxyConfig{}, errors.New("HTTP capture requires emulator host proxy 10.0.2.2:PORT with PORT >= 1024")
	}
	cfg := collector.HTTPProxyConfig{Origins: v.Origins, ListenPort: int(addr.Port()), EmulatorHostAlias: v.EmulatorHostAlias}
	return cfg, cfg.Validate()
}
func (s *Service) startAndroidHTTP(ctx context.Context, env Environment, scope collector.Scope) (*collector.HTTPProxy, error) {
	cfg, e := androidHTTPCollectorConfig(env)
	if e != nil {
		return nil, e
	}
	c := &collector.HTTPProxy{Scope: scope, Store: s.Evidence, Python: s.HTTPNetworkPython, Helper: s.HTTPNetworkHelper, Config: cfg}
	c.OnOwnership = func(pid int) error {
		identity, e := collector.ObserveHTTPProxyProcess(pid)
		if e != nil {
			return e
		}
		if identity.ProcessGroup != pid {
			return errors.New("HTTP collector must own its process group")
		}
		s.mu.Lock()
		record := s.state.Captures[scope.RunID]
		if record.HTTPObserver == nil {
			s.mu.Unlock()
			return errors.New("HTTP collector preparation checkpoint missing")
		}
		copy := *record.HTTPObserver
		copy.Helper = &identity
		record.HTTPObserver = &copy
		s.state.Captures[scope.RunID] = record
		e = s.save()
		s.mu.Unlock()
		if e == nil && s.httpCaptureBoundary != nil {
			s.httpCaptureBoundary(scope.RunID, "owned")
		}
		return e
	}
	if e = c.Start(ctx); e != nil {
		return c, e
	}
	if s.httpCaptureBoundary != nil {
		s.httpCaptureBoundary(scope.RunID, "ready")
	}
	_, e = s.Evidence.Append(evidence.Event{RunID: scope.RunID, AccountID: scope.AccountID, EnvironmentID: scope.EnvironmentID, Kind: "capture.http_proxy", Data: map[string]any{"configuration": env.AndroidHTTPCapture, "listener": c.Listen, "version": "12.3.0", "attribution": "proxy exchanges only; application and device identity unknown"}}, nil)
	return c, e
}
func (s *Service) closeHTTPCheckpoint(run string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	record := s.state.Captures[run]
	if record.HTTPObserver == nil {
		return nil
	}
	copy := *record.HTTPObserver
	if copy.Helper != nil {
		if e := collector.VerifyHTTPProxyProcessAbsent(context.Background(), *copy.Helper); e != nil {
			return e
		}
	}
	copy.Closed = true
	record.HTTPObserver = &copy
	s.state.Captures[run] = record
	return s.save()
}

// Hold the configured port throughout the owner's cleanup transaction. Missing
// helper identity is admissible only for a durable no-configuration checkpoint
// after the original coordinator is absent. No process is signaled here.
func verifyHTTPObserverCleanup(ctx context.Context, env Environment, checkpoint *HTTPObserverCheckpoint) (net.Listener, map[string]any, error) {
	if env.AndroidHTTPCapture == nil {
		if checkpoint != nil {
			return nil, nil, errors.New("HTTP capture configuration unavailable for recorded observer")
		}
		return nil, nil, nil
	}
	if checkpoint == nil {
		return nil, nil, errors.New("HTTP collector cleanup checkpoint unavailable")
	}
	cfg, e := androidHTTPCollectorConfig(env)
	if e != nil {
		return nil, nil, e
	}
	phase := "owned-helper-absent"
	if checkpoint.Helper != nil {
		e = collector.VerifyHTTPProxyProcessAbsent(ctx, *checkpoint.Helper)
	} else if !checkpoint.Closed {
		phase = "configuration-never-admitted"
		e = collector.HTTPProxyOriginalAbsent(ctx, checkpoint.Coordinator)
	}
	if e != nil {
		return nil, nil, e
	}
	listener, e := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(cfg.ListenPort)))
	if e != nil {
		return nil, nil, errors.New("HTTP collector cleanup port is occupied")
	}
	return listener, map[string]any{"phase": phase, "listener_port_reserved": true, "configured_port": cfg.ListenPort, "trailing_evidence_complete": false, "action_replayed": false}, nil
}
func (s *Service) networkArtifact(account string, args map[string]any) (any, error) {
	ref := stringArg(args, "event_ref")
	run, id, ok := strings.Cut(ref, "/")
	if !ok {
		return nil, errors.New("event_ref requires run/event")
	}
	event, found := s.findEvent(account, run, id)
	if !found || event.Kind != "network.http.flow" || event.Artifact == "" {
		return nil, errors.New("network artifact unavailable in account scope")
	}
	raw, e := s.Evidence.Raw(account, run, event.Artifact)
	if e != nil {
		return nil, e
	}
	return map[string]any{"event_ref": ref, "mime_type": "application/json", "bytes": len(raw), "sha256": event.Data["sha256"], "text": string(raw), "sensitivity": "explicit network-original grant; may include authentication headers and private content"}, nil
}

// Small wrappers keep preparation inputs local to service-owned configuration.
func prepareHTTPCheckpoint() (*HTTPObserverCheckpoint, error) {
	p, e := collector.ObserveHTTPProxyProcess(os.Getpid())
	if e != nil {
		return nil, e
	}
	return &HTTPObserverCheckpoint{Coordinator: p}, nil
}
