package spaces

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

const directInfo = `{"id":"direct:127.0.0.1:4321","name":"127.0.0.1","kind":"","runtime":"","runtime_type":"direct","location":"direct","state":"running","status":"ready","endpoints":{"env":"http://127.0.0.1:4321"},"provider_details":{"provider":"direct","url":"http://127.0.0.1:4321"}}`

func TestDirectLoopbackCanonicalAuthority(t *testing.T) {
	for _, name := range []string{"direct:localhost:4321", "direct:[::1]:4321", "direct:127.0.0.2:4321", "direct:example.org:4321", "direct:127.0.0.1:04321", "direct:127.0.0.1:+4321", "direct:127.0.0.1:0", "direct:127.0.0.1:65536", "direct:127.0.0.1:4321/", "direct:127.0.0.1:4321\n"} {
		if (Target{Name: name, WindowTitle: "Form"}).Validate() == nil {
			t.Fatal("noncanonical direct target accepted", name)
		}
	}
	for _, port := range []string{"1", "4321", "65535"} {
		if err := (Target{Name: "direct:127.0.0.1:" + port, WindowTitle: "Form"}).Validate(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestManagedRuntimeReadyStatusRequiresRunningState(t *testing.T) {
	for _, state := range []string{"running", "stopped", "suspended"} {
		r := runtimeInfo{ID: "local:test", Name: "test", Kind: "vm", Runtime: "qemu", RuntimeType: "qemu", State: state, Status: "ready"}
		for _, requireName := range []bool{false, true} {
			if r.matches(Target{Name: "local:test"}, requireName) != (state == "running") {
				t.Fatal("managed endpoint status misinterpreted", r)
			}
		}
		data, _ := json.Marshal(r)
		cfg, _ := readinessFixture(t, string(data), readinessDoctor, "cua 0.7.0")
		if result := CheckReadiness(context.Background(), cfg, Target{Name: "local:test", WindowTitle: "Form"}); result.RuntimeReady != (state == "running") {
			t.Fatal(result)
		}
	}
}

func TestDirectReadinessExactRegistration(t *testing.T) {
	target := Target{Name: "direct:127.0.0.1:4321", WindowTitle: "Form"}
	for _, change := range []func(*runtimeInfo){
		func(r *runtimeInfo) { r.ID = "direct:127.0.0.1:4322" },
		func(r *runtimeInfo) { r.Endpoints.Env = "http://remote:4321" },
		func(r *runtimeInfo) { r.ProviderDetails.URL = "http://remote:4321" },
		func(r *runtimeInfo) { r.ProviderDetails.Provider = "cloud" },
		func(r *runtimeInfo) { r.RuntimeType = "qemu" },
		func(r *runtimeInfo) { r.Status = "stopped" },
		func(r *runtimeInfo) { r.State = "stopped" },
		func(r *runtimeInfo) { r.Location = "remote" },
		func(r *runtimeInfo) { r.Kind = "vm" },
		func(r *runtimeInfo) { r.Name = "other" },
	} {
		var r runtimeInfo
		json.Unmarshal([]byte(directInfo), &r)
		change(&r)
		b, _ := json.Marshal(r)
		cfg, marker := readinessFixture(t, string(b), readinessDoctor, "cua 0.7.0")
		result := CheckReadiness(context.Background(), cfg, target)
		if result.RuntimeReady || result.Reason != "runtime_contract_mismatch" {
			t.Fatal(result, marker)
		}
	}
	cfg, _ := readinessFixture(t, directInfo, readinessDoctor, "cua 0.7.0")
	r := CheckReadiness(context.Background(), cfg, target)
	if !r.RuntimeReady || !r.DriverAttested {
		t.Fatal(r)
	}
	cfg, _ = readinessFixture(t, directInfo, strings.ReplaceAll(readinessDoctor, "0.38.0", "0.39.0"), "cua 0.7.0")
	if CheckReadiness(context.Background(), cfg, target).RuntimeReady {
		t.Fatal("unattested direct driver accepted")
	}
}
