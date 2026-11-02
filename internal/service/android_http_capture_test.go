package service

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/android"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

func httpCaptureEnv() Environment {
	return Environment{ID: "net", Kind: "android-emulator", AndroidPackage: "org.example.app", AndroidHTTPProxy: &android.HTTPProxy{Kind: "http", Address: "10.0.2.2:17345"}, AndroidHTTPCapture: &AndroidHTTPCapture{Origins: []string{"http://10.0.2.2:7345"}, EmulatorHostAlias: true, DisruptiveProxyAssurance: true}}
}
func TestAndroidHTTPCaptureConfigurationAuthority(t *testing.T) {
	env := httpCaptureEnv()
	if e := validateAndroidEnvironment(env); e != nil {
		t.Fatal(e)
	}
	before := interactivePolicyHash(env)
	env.AndroidHTTPCapture.Origins = []string{"http://10.0.2.2:7346"}
	if before == interactivePolicyHash(env) {
		t.Fatal("changed capture policy retained workflow authority")
	}
	for _, change := range []func(*Environment){func(v *Environment) { v.Kind = "android-usb" }, func(v *Environment) { v.AndroidHTTPCapture.DisruptiveProxyAssurance = false }, func(v *Environment) { v.AndroidHTTPProxy.Kind = "direct" }, func(v *Environment) { v.AndroidHTTPProxy.Address = "127.0.0.1:17345" }, func(v *Environment) { v.AndroidHTTPCapture.Origins = []string{"https://10.0.2.2:443"} }} {
		v := httpCaptureEnv()
		change(&v)
		if validateAndroidEnvironment(v) == nil {
			t.Fatal("invalid capture policy admitted", v)
		}
	}
	var v AndroidHTTPCapture
	if json.Unmarshal([]byte(`{"origins":[],"unknown":true}`), &v) == nil {
		t.Fatal("unknown capture configuration admitted")
	}
}
func TestNetworkOriginalRequiresSeparateGrant(t *testing.T) {
	s, _ := accountFixture(t)
	account := "a"
	ctx := context.Background()
	event, e := s.Evidence.Append(evidence.Event{AccountID: account, EnvironmentID: "env-a", RunID: "netrun", Kind: "network.http.flow", Data: map[string]any{}}, []byte(`{"request":{"authorization":"private"}}`))
	if e != nil {
		t.Fatal(e)
	}
	args := map[string]any{"account_id": account, "event_ref": "netrun/" + event.ID}
	s.mu.Lock()
	a := s.state.Accounts[account]
	a.Grants = map[string][]string{"agent": {"evidence.artifact"}}
	s.state.Accounts[account] = a
	s.mu.Unlock()
	if _, e = s.Call(ctx, "agent", "evidence.network", args); e == nil {
		t.Fatal("screenshot grant admitted network original")
	}
	if _, e = s.Call(ctx, "owner", "evidence.artifact", args); e == nil {
		t.Fatal("network original escaped through artifact category")
	}
	s.mu.Lock()
	a.Grants["agent"] = []string{"evidence.network"}
	s.state.Accounts[account] = a
	s.mu.Unlock()
	if _, e = s.Call(ctx, "agent", "evidence.network", args); e != nil {
		t.Fatal(e)
	}
	if allowedOperation(Account{Principals: []string{"agent"}}, "agent", "evidence.network") {
		t.Fatal("network default-granted")
	}
}
