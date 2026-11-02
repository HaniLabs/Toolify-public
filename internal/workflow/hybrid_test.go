package workflow

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/nativebroker"
)

func TestRealHybridSandboxAndCancellation(t *testing.T) {
	goBin := os.Getenv("WORKFLOW_TEST_GO")
	if goBin == "" || (runtime.GOOS != "darwin" && (runtime.GOOS != "linux" || os.Getenv("WORKFLOW_LINUX_SANDBOX_TEST") != "1")) {
		t.Skip("real macOS compiler and sandbox required")
	}
	var hits atomic.Int32
	outside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); w.Write([]byte("denied")) }))
	defer outside.Close()
	secret := filepath.Join(t.TempDir(), "host-secret")
	os.WriteFile(secret, []byte("private-host-content"), 0600)
	source := `package main
import("context";"net";"bytes";"encoding/json";"fmt";"net/http";"os";"time")
func main(){
 if _,err:=os.ReadFile(` + fmt.Sprintf("%q", secret) + `);err==nil{panic("host file readable")}
 if p,err:=os.StartProcess("/bin/echo",[]string{"echo","child"},&os.ProcAttr{});err==nil{p.Kill();panic("subprocess authority")}
 client:=&http.Client{Timeout:2*time.Second}
 if _,err:=client.Get(` + fmt.Sprintf("%q", outside.URL) + `);err==nil{panic("direct network authority")}
 if os.Getenv("WORKFLOW_SESSION_JSON")!=""||os.Getenv("WORKFLOW_BROKER_TOKEN")!=""||os.Getenv("WORKFLOW_NATIVE_TOKEN")!=""{panic("foreign capability")}
 if socket:=os.Getenv("WORKFLOW_BROKER_SOCKET");socket!=""{client.Transport=&http.Transport{DialContext:func(ctx context.Context,_,_ string)(net.Conn,error){return (&net.Dialer{}).DialContext(ctx,"unix",socket)}}}
 uiReq,_:=http.NewRequest("POST",os.Getenv("WORKFLOW_HYBRID_URL")+"/v1/call",bytes.NewBufferString(` + "`" + `{"operation":"browser.snapshot","arguments":{}}` + "`" + `))
 uiReq.Header.Set("Authorization","Bearer "+os.Getenv("WORKFLOW_HYBRID_TOKEN"));uiRes,uiErr:=client.Do(uiReq);if uiErr!=nil||uiRes.StatusCode!=200{panic("UI operation denied")};uiRes.Body.Close()
 var input map[string]string;json.NewDecoder(os.Stdin).Decode(&input)
 raw,_:=json.Marshal(map[string]any{"operation":"device.read","arguments":input})
 req,_:=http.NewRequest("POST",os.Getenv("WORKFLOW_HYBRID_URL")+"/v1/call",bytes.NewReader(raw))
 req.Header.Set("Authorization","Bearer "+os.Getenv("WORKFLOW_HYBRID_TOKEN"))
 res,err:=client.Do(req);if err!=nil{panic(err)};defer res.Body.Close();if res.StatusCode!=200{panic("native operation denied")}
 var reply struct{Result map[string]any};if json.NewDecoder(res.Body).Decode(&reply)!=nil{panic("invalid reply")}
 reply.Result["token"]=os.Getenv("WORKFLOW_HYBRID_TOKEN");b,_:=json.Marshal(reply.Result);fmt.Println(string(b))
}`
	m := Manager{Root: t.TempDir(), Go: goBin}
	v, err := m.Create(Spec{Name: "native", AccountID: "a", Mode: "hybrid", Transport: "hybrid", RequiresAuth: true, ReadOnly: true, TimeoutSeconds: 5, Operations: []string{"browser.snapshot", "device.read"}, Evidence: []string{"run/event"}, Source: source})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.Build(context.Background(), v.ID); err != nil {
		t.Fatal(err)
	}
	op := nativebroker.Operation{ID: "device.read", ReadOnly: true, MaxCalls: 1, Handle: func(ctx context.Context, args json.RawMessage) (json.RawMessage, error) {
		var in map[string]string
		if json.Unmarshal(args, &in) != nil || len(in) != 1 {
			return nil, fmt.Errorf("bad arguments")
		}
		values := map[string]any{"level": 23, "status": "charging"}
		value, ok := values[in["field"]]
		if !ok {
			return nil, fmt.Errorf("unknown field")
		}
		return json.Marshal(map[string]any{"value": value})
	}}
	ui := nativebroker.Operation{ID: "browser.snapshot", ReadOnly: true, MaxCalls: 1, Handle: func(context.Context, json.RawMessage) (json.RawMessage, error) { return []byte(`{}`), nil }}
	for _, field := range []string{"level", "status"} {
		result, err := m.RunHybrid(context.Background(), v.ID, json.RawMessage(fmt.Sprintf(`{"field":%q}`, field)), true, []nativebroker.Operation{ui, op})
		if err != nil {
			t.Fatal(err)
		}
		var got map[string]any
		json.Unmarshal(result.Output, &got)
		if got["token"] != "[REDACTED]" || result.Hybrid == nil || result.Hybrid.Failed || result.Hybrid.Calls["device.read"] != 1 || hits.Load() != 0 {
			t.Fatal(result, string(result.Output))
		}
		if field == "level" && got["value"] != float64(23) || field == "status" && got["value"] != "charging" {
			t.Fatal(got)
		}
	}
	if _, err = m.Run(context.Background(), v.ID, []byte(`{}`), true); err == nil {
		t.Fatal("interactive workflow ran through HTTP authority")
	}
	if _, err = m.RunHybrid(context.Background(), v.ID, []byte(`{}`), false, []nativebroker.Operation{ui, op}); err == nil {
		t.Fatal("unvalidated version ran routinely")
	}
	started := make(chan struct{})
	finished := make(chan struct{})
	op.Handle = func(ctx context.Context, _ json.RawMessage) (json.RawMessage, error) {
		close(started)
		<-ctx.Done()
		close(finished)
		return nil, ctx.Err()
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		r, e := m.RunHybrid(ctx, v.ID, []byte(`{"field":"level"}`), true, []nativebroker.Operation{ui, op})
		if e == nil || r.Hybrid == nil || !r.Hybrid.Failed {
			t.Error("cancellation lost interactive report", r, e)
		}
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("interactive callback did not start")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("cancellation failed to join")
	}
	select {
	case <-finished:
	default:
		t.Fatal("interactive callback survived runner")
	}
	if v, _ := m.Get(v.ID); v.Validated {
		t.Fatal("runtime checks promoted without outcome validation")
	}
}

func TestHybridAuthorityAndRetention(t *testing.T) {
	m := Manager{Root: t.TempDir()}
	spec := Spec{Name: "hybrid", AccountID: "a", Mode: "hybrid", Transport: "hybrid", ReadOnly: true, TimeoutSeconds: 1, Operations: []string{"browser.snapshot", "catalog.lookup"}, Evidence: []string{"discovery/event"}, Source: "package main;func main(){}"}
	v, err := m.Create(spec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.RunInteractive(context.Background(), v.ID, []byte(`{}`), true, nil); err == nil {
		t.Fatal("interactive entry granted hybrid")
	}
	if _, err = m.RunApplication(context.Background(), v.ID, []byte(`{}`), true, nil); err == nil {
		t.Fatal("native entry granted hybrid")
	}
	_, err = m.RecordValidation(v.ID, Validation{Input: []byte(`{}`), Match: false, HybridEvidence: []string{"hybrid-failure/event"}})
	if err != nil {
		t.Fatal(err)
	}
	runs, err := m.ProtectedRuns("a")
	if err != nil || !runs["hybrid-failure"] {
		t.Fatal("hybrid failure provenance lost", err)
	}
	for _, change := range []func(*Spec){func(s *Spec) { s.Transport = "broker" }, func(s *Spec) { s.AllowedOrigins = []string{"http://127.0.0.1:7323"} }, func(s *Spec) { s.ReadOnly = false }} {
		bad := spec
		change(&bad)
		if _, err = m.Create(bad); err == nil {
			t.Fatal("hybrid contract admitted excess authority")
		}
	}
}
