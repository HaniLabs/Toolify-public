package android

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func hostServer(t *testing.T, handler func(net.Conn)) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			go func() { defer c.Close(); handler(c) }()
		}
	}()
	return l.Addr().String()
}
func readHostRequest(c net.Conn) string {
	c.SetDeadline(time.Now().Add(time.Second))
	b := make([]byte, 4)
	if _, e := io.ReadFull(c, b); e != nil {
		return ""
	}
	n, e := parseHex(string(b))
	if e != nil {
		return ""
	}
	b = make([]byte, n)
	if _, e := io.ReadFull(c, b); e != nil {
		return ""
	}
	return string(b)
}
func TestHostInventoryProtocol(t *testing.T) {
	address := hostServer(t, func(c net.Conn) {
		var body string
		switch readHostRequest(c) {
		case "host:version":
			body = "0029"
		case "host:devices-l":
			body = "phone device usb:1-2 product:test model:Test_Phone device:phone transport_id:1\nwaiting unauthorized usb:1-3 transport_id:2\nemulator-5554 device transport_id:3\n192.0.2.1:5555 device transport_id:4\nadb-wireless._adb-tls-connect._tcp device transport_id:5\noff offline usb:1-4 transport_id:6\n"
		default:
			return
		}
		fmt.Fprintf(c, "OKAY%04x%s", len(body), body)
	})
	r := CheckHost(context.Background(), address)
	if r.Status != "observed" || r.ServerVersion != 41 || len(r.Devices) != 6 {
		t.Fatal(r)
	}
	for i, d := range r.Devices {
		if d.USBCandidate != (i == 0) {
			t.Fatal(d)
		}
	}
	if r.Devices[2].Kind != "emulator" || r.Devices[3].Kind != "network" || r.Devices[4].Kind != "network" {
		t.Fatal(r)
	}
}
func TestHostInventoryRejectsMalformedAndAmbiguous(t *testing.T) {
	for _, s := range []string{
		"a", "a device transport_id:0", "a device transport_id:-1", "a device transport_id:01", "a device transport_id:1 transport_id:2",
		"a device transport_id:1\nb device transport_id:1", "a device\na offline", "a device usb:", "a device usb:1 usb:2", "a device\x00", "a device\x1b", "a device model:é", "a device unexpected",
		strings.Repeat("x", hostPayloadLimit+1),
	} {
		if _, err := parseDevices(s); err == nil {
			t.Fatalf("accepted %.100q", s)
		}
	}
	var b strings.Builder
	for i := 0; i < 129; i++ {
		fmt.Fprintf(&b, "device%d offline\n", i)
	}
	if _, err := parseDevices(b.String()); err == nil {
		t.Fatal("accepted oversized list")
	}
	devices, err := parseDevices("x no permissions (user in plugdev group); see documentation\ny device\nz recovery usb:2 transport_id:4\nemulator-5554 device usb:3 transport_id:5\n")
	if err != nil || len(devices) != 4 {
		t.Fatal(devices, err)
	}
	for _, d := range devices {
		if d.USBCandidate {
			t.Fatal(d)
		}
	}
}
func TestHostAddressAndUnconfigured(t *testing.T) {
	for _, a := range []string{"localhost:5037", "192.0.2.1:5037", "0.0.0.0:5037", "127.0.0.1:0", "127.0.0.1:65536", "127.0.0.1:05037", "[::1%en0]:5037", "http://127.0.0.1:5037"} {
		if ValidateHostAddress(a) == nil {
			t.Fatal(a)
		}
	}
	for _, a := range []string{"", "127.0.0.1:5037", "[::1]:5037"} {
		if err := ValidateHostAddress(a); err != nil {
			t.Fatal(err)
		}
	}
	if r := CheckHost(context.Background(), ""); r.Status != "unconfigured" || len(r.Devices) != 0 {
		t.Fatal(r)
	}
}
func TestHostProtocolFailuresDoNotReturnPartialDevices(t *testing.T) {
	for _, response := range []string{"FAIL0006secret", "NOPE", "OKAYzzzz", "OKAY0008short", "OKAY0003xyz", "OKAY0004+029", "OKAY00040000"} {
		t.Run(response, func(t *testing.T) {
			address := hostServer(t, func(c net.Conn) { readHostRequest(c); io.WriteString(c, response) })
			r := CheckHost(context.Background(), address)
			if r.Status != "unavailable" || len(r.Devices) != 0 || strings.Contains(r.Reason, "secret") {
				t.Fatal(r)
			}
		})
	}
}
func TestHostCancellationInterruptsRead(t *testing.T) {
	started := make(chan struct{})
	address := hostServer(t, func(c net.Conn) { readHostRequest(c); close(started); b := make([]byte, 1); c.Read(b) })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan HostReport, 1)
	go func() { done <- CheckHost(ctx, address) }()
	<-started
	cancel()
	select {
	case r := <-done:
		if r.Status != "unavailable" {
			t.Fatal(r)
		}
	case <-time.After(time.Second):
		t.Fatal("cancellation did not close connection")
	}
}
func TestHostDeadline(t *testing.T) {
	address := hostServer(t, func(c net.Conn) { readHostRequest(c); b := make([]byte, 1); c.Read(b) })
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	start := time.Now()
	r := CheckHost(ctx, address)
	if r.Status != "unavailable" || time.Since(start) > time.Second {
		t.Fatal(r)
	}
}
