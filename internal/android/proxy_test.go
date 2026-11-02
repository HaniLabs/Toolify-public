package android

import (
	"encoding/json"
	"testing"
)

func TestAndroidProxyRejectsUnboundedConfiguration(t *testing.T) {
	for _, raw := range []string{`{"kind":"http","address":"10.0.2.2:8080"}`, `{"kind":"direct"}`} {
		var p HTTPProxy
		if json.Unmarshal([]byte(raw), &p) != nil || p.Binding() == "" {
			t.Fatal(raw)
		}
	}
	for _, raw := range []string{`{"kind":"http","address":"host:8080"}`, `{"kind":"http","address":"10.0.2.2:0080"}`, `{"kind":"http","address":"10.0.2.2:0"}`, `{"kind":"http","address":"[::1]:8080"}`, `{"kind":"http","address":"0.0.0.0:8080"}`, `{"kind":"http","address":"224.1.2.3:8080"}`, `{"kind":"http","address":"10.0.2.2:80","password":"secret"}`, `{"kind":"direct","address":"10.0.2.2:80"}`} {
		var p HTTPProxy
		if json.Unmarshal([]byte(raw), &p) == nil {
			t.Fatal("invalid config admitted", raw)
		}
	}
}
