//go:build linux && (arm64 || amd64)

package service

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/broker"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

// Coordinator test with synthetic validation evidence, not Cua/UI certification.
// Builds, operation transport, process isolation and jobs are real.
func TestLinuxServiceBrokerJobsRestartAndDisconnect(t *testing.T) {
	compiler := os.Getenv("WORKFLOW_TEST_GO")
	if compiler == "" || os.Getenv("WORKFLOW_LINUX_SANDBOX_TEST") != "1" {
		t.Skip("real Linux compiler and sandbox required")
	}
	started := make(chan struct{}, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if q == "slow" {
			select {
			case started <- struct{}{}:
			default:
			}
		}
		fmt.Fprintf(w, `{"query":%q}`, q)
	}))
	defer upstream.Close()
	s, root := accountFixture(t)
	s.Workflows.Go = compiler
	rule := broker.Rule{ID: "lookup", URL: upstream.URL + "/lookup", Method: "GET", Network: "loopback", ReadOnly: true, MaxCalls: 1, MaxResponseBytes: 1024, Query: map[string]broker.Parameter{"q": {Required: true, MaxBytes: 20}}}
	must := func(op string, args map[string]any) any {
		t.Helper()
		r, e := s.Call(context.Background(), "owner", op, args)
		if e != nil {
			t.Fatal(op, e)
		}
		return r
	}
	must("environment.put", map[string]any{"id": "linux-env", "kind": "browser", "origins": []string{upstream.URL}, "http_rules": []broker.Rule{rule}})
	must("account.put", map[string]any{"id": "linux", "environment_id": "linux-env", "principals": []string{"agent"}})
	source := `package main
import("bytes";"context";"encoding/base64";"encoding/json";"net";"net/http";"os";"time")
func main(){
 var in struct{Query string;Delay bool};json.NewDecoder(os.Stdin).Decode(&in)
 body,_:=json.Marshal(map[string]any{"operation":"lookup","query":map[string]string{"q":in.Query}})
 req,_:=http.NewRequest("POST",os.Getenv("WORKFLOW_BROKER_URL")+"/v1/request",bytes.NewReader(body))
 req.Header.Set("Authorization","Bearer "+os.Getenv("WORKFLOW_BROKER_TOKEN"))
 client:=&http.Client{Timeout:time.Second,Transport:&http.Transport{DialContext:func(ctx context.Context,_,_ string)(net.Conn,error){return (&net.Dialer{}).DialContext(ctx,"unix",os.Getenv("WORKFLOW_BROKER_SOCKET"))}}}
 res,err:=client.Do(req);if err!=nil{panic(err)};defer res.Body.Close();if res.StatusCode!=200{panic("broker denied")}
 var result map[string]json.RawMessage;if json.NewDecoder(res.Body).Decode(&result)!=nil{panic("bad reply")};var encoded string;if json.Unmarshal(result["body_base64"],&encoded)!=nil{panic("bad body")};out,_:=base64.StdEncoding.DecodeString(encoded)
 if in.Delay{time.Sleep(30*time.Second)}
 os.Stdout.Write(out)
}`
	v, err := s.Workflows.Create(workflow.Spec{Name: "linux-job", AccountID: "linux", Mode: "http", Transport: "broker", ReadOnly: true, Operations: []string{"lookup"}, TimeoutSeconds: 60, AllowedOrigins: []string{upstream.URL}, Evidence: []string{"synthetic/event"}, Source: source})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Workflows.Build(context.Background(), v.ID); err != nil {
		t.Fatal(err)
	}
	cases := []workflow.Validation{{Input: json.RawMessage(`{"Query":"blue"}`), Expected: json.RawMessage(`{"query":"blue"}`)}, {Input: json.RawMessage(`{"Query":"green"}`), Expected: json.RawMessage(`{"query":"green"}`)}}
	if _, err = s.Workflows.ValidateAuthorized(context.Background(), v.ID, cases, "", []broker.Rule{rule}); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Call(context.Background(), "agent", "workflow.run", map[string]any{"account_id": "linux", "version_id": v.ID, "input": map[string]any{"Query": "no-grant"}}); err == nil {
		t.Fatal("operation grant bypassed")
	}
	job := must("workflow.run", map[string]any{"account_id": "linux", "version_id": v.ID, "input": map[string]any{"Query": "red"}}).(Job)
	deadline := time.Now().Add(10 * time.Second)
	for {
		job = must("job.get", map[string]any{"account_id": "linux", "job_id": job.ID}).(Job)
		if job.State != "queued" && job.State != "running" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("job did not finish", job)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if job.State != "completed" || job.Result == nil || job.Result.Execution == nil || !job.Result.Execution.ChildExited || job.Result.Broker == nil || job.Result.Broker.Calls["lookup"] != 1 || string(job.Result.Output) != `{"query":"red"}` {
		t.Fatal("real Linux job failed", job)
	}
	s.Close()
	reopened, err := New(root, compiler, "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	s = reopened
	persisted := must("job.get", map[string]any{"account_id": "linux", "job_id": job.ID}).(Job)
	if persisted.State != "completed" || !persisted.Result.Execution.ChildExited {
		t.Fatal("result lost across restart", persisted)
	}
	slow := must("workflow.run", map[string]any{"account_id": "linux", "version_id": v.ID, "input": map[string]any{"Query": "slow", "Delay": true}}).(Job)
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("restarted job did not reach broker")
	}
	must("account.disconnect", map[string]any{"account_id": "linux"})
	s.mu.Lock()
	defer s.mu.Unlock()
	final := s.state.Jobs[slow.ID]
	if final.State != "canceled" || len(s.jobDone) != 0 || s.leases["linux-env"] != "" {
		t.Fatal("disconnect failed to drain job and lease", final)
	}
}
