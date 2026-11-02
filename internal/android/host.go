package android

// Host inspection uses only ADB host services, never a device transport. In
// particular, invoking the adb CLI here would implicitly start/replace a daemon.
import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

const hostPayloadLimit = 65535
const hostDeviceLimit = 128

type HostDevice struct {
	Serial       string `json:"serial"`
	State        string `json:"state"`
	TransportID  uint64 `json:"transport_id,omitempty"`
	USB          string `json:"usb,omitempty"`
	Model        string `json:"model,omitempty"`
	Product      string `json:"product,omitempty"`
	Device       string `json:"device,omitempty"`
	Kind         string `json:"kind"`
	USBCandidate bool   `json:"usb_candidate"`
}

type HostReport struct {
	CheckedAt     time.Time    `json:"checked_at"`
	Status        string       `json:"status"`
	Reason        string       `json:"reason,omitempty"`
	ServerVersion uint64       `json:"server_version,omitempty"`
	Devices       []HostDevice `json:"devices"`
	Scope         string       `json:"scope"`
}

// ValidateHostAddress permits an omitted opt-in setting and literal loopback
// TCP only. No DNS, remote debugging, per-call address or environment fallback.
func ValidateHostAddress(address string) error {
	if address == "" {
		return nil
	}
	host, port, err := net.SplitHostPort(address)
	ip := net.ParseIP(host)
	n, pe := strconv.ParseUint(port, 10, 16)
	if err != nil || ip == nil || !ip.IsLoopback() || pe != nil || n == 0 || strconv.FormatUint(n, 10) != port {
		return errors.New("Android ADB address must be a literal loopback host and port 1..65535")
	}
	return nil
}

func CheckHost(ctx context.Context, address string) HostReport {
	r := HostReport{CheckedAt: time.Now().UTC(), Status: "unconfigured", Devices: []HostDevice{}, Scope: "Point-in-time local ADB host metadata only; server assertions, not device identity, account isolation, app readiness or Cua interaction. Separate queries are not atomic. No daemon startup, device commands, pairing or attachment."}
	if address == "" {
		return r
	}
	r.Status = "unavailable"
	if err := ValidateHostAddress(address); err != nil {
		r.Reason = err.Error()
		return r
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	version, err := hostQuery(ctx, address, "host:version")
	if err != nil {
		r.Reason = "ADB version query failed: " + err.Error()
		return r
	}
	if len(version) != 4 {
		r.Reason = "ADB version response must contain four hexadecimal digits"
		return r
	}
	v, err := parseHex(version)
	if err != nil || v == 0 {
		r.Reason = "ADB version response invalid"
		return r
	}
	r.ServerVersion = v
	payload, err := hostQuery(ctx, address, "host:devices-l")
	if err != nil {
		r.Reason = "ADB inventory query failed: " + err.Error()
		return r
	}
	devices, err := parseDevices(payload)
	if err != nil {
		r.Reason = err.Error()
		return r
	}
	r.Devices = devices
	r.Status = "observed"
	return r
}

func parseHex(s string) (uint64, error) {
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return 0, errors.New("invalid hexadecimal field")
		}
	}
	return strconv.ParseUint(s, 16, 16)
}

func hostQuery(ctx context.Context, address, request string) (string, error) {
	if request != "host:version" && request != "host:devices-l" {
		return "", errors.New("unsupported ADB host query")
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", address)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return "", err
		}
	}
	if _, err := io.WriteString(conn, fmt.Sprintf("%04x%s", len(request), request)); err != nil {
		return "", err
	}
	status := make([]byte, 4)
	if _, err := io.ReadFull(conn, status); err != nil {
		return "", err
	}
	if string(status) != "OKAY" && string(status) != "FAIL" {
		return "", errors.New("invalid ADB response status")
	}
	size := make([]byte, 4)
	if _, err := io.ReadFull(conn, size); err != nil {
		return "", err
	}
	n, err := parseHex(string(size))
	if err != nil || n > hostPayloadLimit {
		return "", errors.New("invalid ADB payload length")
	}
	payload := make([]byte, int(n))
	if _, err := io.ReadFull(conn, payload); err != nil {
		return "", err
	}
	// Server error strings are untrusted and may contain host/device secrets.
	if string(status) == "FAIL" {
		return "", errors.New("ADB server refused host query")
	}
	return string(payload), nil
}

func parseDevices(payload string) ([]HostDevice, error) {
	out := []HostDevice{}
	serials := map[string]bool{}
	transports := map[uint64]bool{}
	if len(payload) > hostPayloadLimit {
		return nil, errors.New("ADB inventory exceeds byte limit")
	}
	for _, c := range payload {
		if c > 126 || c < 32 && c != '\n' && c != '\t' {
			return nil, errors.New("ADB inventory contains unsupported characters")
		}
	}
	for _, line := range strings.Split(payload, "\n") {
		if line == "" {
			continue
		}
		if len(out) == hostDeviceLimit {
			return nil, errors.New("ADB inventory exceeds device limit")
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || len(fields[0]) > 256 || serials[fields[0]] {
			return nil, errors.New("ADB inventory has invalid or duplicate serial")
		}
		d := HostDevice{Serial: fields[0], State: fields[1], Kind: "unknown"}
		serials[d.Serial] = true
		// Linux adb may emit a free-text permissions diagnostic. Preserve only its
		// recognized state, never pretend the diagnostic is an authorized transport.
		start := 2
		if d.State == "no" && len(fields) >= 3 && fields[2] == "permissions" {
			d.State = "no permissions"
			start = len(fields)
		}
		seen := map[string]bool{}
		for _, field := range fields[start:] {
			key, value, ok := strings.Cut(field, ":")
			if !ok || value == "" || seen[key] {
				return nil, errors.New("ADB inventory has malformed or duplicate descriptor")
			}
			seen[key] = true
			switch key {
			case "usb":
				d.USB = value
			case "model":
				d.Model = value
			case "product":
				d.Product = value
			case "device":
				d.Device = value
			case "transport_id":
				id, err := strconv.ParseUint(value, 10, 64)
				if err != nil || id == 0 || transports[id] || strconv.FormatUint(id, 10) != value {
					return nil, errors.New("ADB inventory has invalid or duplicate transport ID")
				}
				d.TransportID = id
				transports[id] = true
			}
		}
		switch {
		case strings.HasPrefix(d.Serial, "emulator-"):
			d.Kind = "emulator"
		case strings.Contains(d.Serial, ":") || strings.Contains(d.Serial, "._adb-tls-"):
			d.Kind = "network"
		case d.USB != "":
			d.Kind = "usb"
		}
		d.USBCandidate = d.Kind == "usb" && d.State == "device" && d.TransportID != 0
		out = append(out, d)
	}
	return out, nil
}
