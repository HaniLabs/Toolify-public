//go:build linux && (arm64 || amd64)

package workflow

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/broker"
)

func TestLinuxWorkflowBudgetsContractsAndDirectRefusal(t *testing.T) {
	if os.Getenv("WORKFLOW_LINUX_SANDBOX_TEST") != "1" || os.Getenv("WORKFLOW_TEST_GO") == "" {
		t.Skip("explicit real Linux runner test required")
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("{}")) }))
	defer upstream.Close()
	m := Manager{Root: t.TempDir(), Go: os.Getenv("WORKFLOW_TEST_GO")}
	source := `package main
import("encoding/json";"fmt";"os";"strings";"time")
func main(){
 var input struct{Mode string};json.NewDecoder(os.Stdin).Decode(&input)
 switch input.Mode{
 case "cpu":for{}
 case "memory":b:=make([]byte,100<<20);for i:=range b{b[i]=1};time.Sleep(time.Second);fmt.Fprintln(os.Stderr,b[len(b)-1])
 case "sleep":time.Sleep(30*time.Second)
 case "output":fmt.Print(strings.Repeat("x",2<<20));return
 case "contract":fmt.Print("{\"value\":17}");return
 case "multiple":fmt.Print("{} {}");return
 }
 fmt.Print("{\"value\":\"ok\"}")
}`
	spec := Spec{Name: "linux-protocol", AccountID: "a", Mode: "http", Transport: "broker", ReadOnly: true, TimeoutSeconds: 5, CPUSeconds: 1, MemoryMiB: 32, Operations: []string{"lookup"}, Evidence: []string{"run/event"}, AllowedOrigins: []string{upstream.URL}, Source: source, InputSchema: json.RawMessage(`{"type":"object","properties":{"Mode":{"type":"string"}},"additionalProperties":false}`), OutputSchema: json.RawMessage(`{"type":"object","properties":{"value":{"type":"string"}},"required":["value"],"additionalProperties":false}`)}
	v, err := m.Create(spec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.Build(context.Background(), v.ID); err != nil {
		t.Fatal(err)
	}
	rules := []broker.Rule{{ID: "lookup", URL: upstream.URL + "/lookup", Method: "GET", Network: "loopback", ReadOnly: true, MaxCalls: 1, MaxResponseBytes: 1024}}
	for _, mode := range []string{"cpu", "memory", "output", "contract", "multiple", "sleep", "valid"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if mode == "sleep" {
				timer := time.AfterFunc(250*time.Millisecond, cancel)
				defer timer.Stop()
			}
			raw, _ := json.Marshal(map[string]string{"Mode": mode})
			r, err := m.RunAuthorized(ctx, v.ID, raw, true, "", rules)
			if r.Execution == nil || !r.Execution.CgroupLimitsApplied || !r.Execution.LimitsApplied || !r.Execution.ChildExited || len(r.Execution.Namespaces) != 6 {
				t.Fatalf("isolation missing: %+v %v", r.Execution, err)
			}
			if mode == "valid" {
				if err != nil || string(r.Output) != `{"value":"ok"}` {
					t.Fatal(err, string(r.Output))
				}
				return
			}
			if err == nil || len(r.Output) != 0 {
				t.Fatalf("invalid output accepted: mode=%s err=%v bytes=%d", mode, err, len(r.Output))
			}
			if mode == "cpu" && !r.Execution.CPUExceeded {
				t.Fatal("CPU enforcement missing", err, r.Execution)
			}
			if mode == "memory" && !r.Execution.MemoryExceeded {
				t.Fatal("memory enforcement missing", err, r.Execution)
			}
			if mode == "sleep" && r.Execution.ContextError != "context canceled" {
				t.Fatal("cancellation missing", err, r.Execution)
			}
		})
	}
	// A fresh native build cannot unlock the old direct-network transport.
	spec.Transport = "direct"
	spec.Operations = nil
	direct, err := m.Create(spec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.Build(context.Background(), direct.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = m.Run(context.Background(), direct.ID, []byte("{}"), true); err == nil || !strings.Contains(err.Error(), "declared operation broker") {
		t.Fatal("Linux direct networking admitted", err)
	}
}
