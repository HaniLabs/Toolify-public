package service

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

func TestNetworkDiscoveryRequiresBothGrantsAndAccountScope(t *testing.T) {
	s, _ := accountFixture(t)
	s.state.Captures["run"] = CaptureRecord{RunID: "run", AccountID: "a", EnvironmentID: "env-a", State: "completed"}
	flow := "00000000-0000-0000-0000-000000000001"
	raw, _ := json.Marshal(map[string]any{"flow_id": flow, "url": "http://127.0.0.1:7345/catalog?q=private-query", "origin": "http://127.0.0.1:7345", "method": "GET", "status": 200, "started": 1, "finished": 2, "request": map[string]any{"body_base64": []byte{}}, "response": map[string]any{"body_base64": []byte(`{"total":8}`)}})
	_, err := s.Evidence.Append(evidence.Event{RunID: "run", AccountID: "a", EnvironmentID: "env-a", Kind: "network.http.flow", RequestID: flow, TargetType: "http-proxy", TargetID: "127.0.0.1:12345", Clock: evidence.Clock{Source: "mitmproxy-host-wall", Unit: "unix-seconds"}}, raw)
	if err != nil {
		t.Fatal(err)
	}
	args := map[string]any{"account_id": "a", "run_id": "run"}
	ctx := context.Background()
	a := s.state.Accounts["a"]
	for _, grants := range [][]string{{"operations.network.discover"}, {"evidence.network"}, {"operations.discover", "evidence.artifact"}} {
		a.Grants = map[string][]string{"agent": grants}
		s.state.Accounts["a"] = a
		if _, err := s.Call(ctx, "agent", "operations.network.discover", args); err == nil {
			t.Fatal("permission bypass", grants)
		}
	}
	a.Grants = map[string][]string{"agent": {"operations.network.discover", "evidence.network"}}
	s.state.Accounts["a"] = a
	v, err := s.Call(ctx, "agent", "operations.network.discover", args)
	if err != nil || v.(map[string]any)["flows_read"] != 1 {
		t.Fatal(v, err)
	}
	if _, err := s.discoverNetworkOperations(ctx, "b", "run"); err == nil {
		t.Fatal("cross-account capture exposed")
	}
	if allowedOperation(Account{Principals: []string{"agent"}}, "agent", "operations.network.discover") {
		t.Fatal("new raw-reading analysis default granted")
	}
}

func TestNetworkDiscoveryMissingOriginalsStillBounded(t *testing.T) {
	s, _ := accountFixture(t)
	s.state.Captures["run"] = CaptureRecord{RunID: "run", AccountID: "a", EnvironmentID: "env-a", State: "completed"}
	for i := 0; i < 270; i++ {
		if _, err := s.Evidence.Append(evidence.Event{RunID: "run", AccountID: "a", EnvironmentID: "env-a", Kind: "network.http.flow"}, nil); err != nil {
			t.Fatal(err)
		}
	}
	v, err := s.discoverNetworkOperations(context.Background(), "a", "run")
	if err != nil {
		t.Fatal(err)
	}
	result := v.(map[string]any)
	if result["flows_inspected"] != 256 || result["flows_read"] != 0 {
		t.Fatal(result)
	}
}
