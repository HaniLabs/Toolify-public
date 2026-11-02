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

func TestApplicationModeContract(t *testing.T) {
	m := Manager{Root: t.TempDir()}
	base := Spec{Name: "native", AccountID: "a", Mode: "application-api", Transport: "native", ReadOnly: true, TimeoutSeconds: 5, Operations: []string{"device.read"}, Evidence: []string{"run/event"}, Source: "package main;func main(){}"}
	for _, change := range []func(*Spec){func(s *Spec) { s.ReadOnly = false }, func(s *Spec) { s.RequiresAuth = true }, func(s *Spec) { s.AllowedOrigins = []string{"http://127.0.0.1:7"} }, func(s *Spec) { s.Transport = "direct" }, func(s *Spec) { s.Operations = nil }, func(s *Spec) { s.Operations = []string{"device.read", "device.read"} }, func(s *Spec) { s.Mode = "http" }} {
		s := base
		change(&s)
		if _, err := m.Create(s); err == nil {
			t.Fatal("invalid native contract admitted", s)
		}
	}
	if _, err := m.Create(base); err != nil {
		t.Fatal(err)
	}
}
func TestRealApplicationSandboxAndCancellation(t *testing.T) {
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
 if os.Getenv("WORKFLOW_SESSION_JSON")!=""||os.Getenv("WORKFLOW_BROKER_TOKEN")!=""{panic("foreign capability")}
 if socket:=os.Getenv("WORKFLOW_BROKER_SOCKET");socket!=""{client.Transport=&http.Transport{DialContext:func(ctx context.Context,_,_ string)(net.Conn,error){return (&net.Dialer{}).DialContext(ctx,"unix",socket)}}}
 var input map[string]string;json.NewDecoder(os.Stdin).Decode(&input)
 raw,_:=json.Marshal(map[string]any{"operation":"device.read","arguments":input})
 req,_:=http.NewRequest("POST",os.Getenv("WORKFLOW_NATIVE_URL")+"/v1/call",bytes.NewReader(raw))
 req.Header.Set("Authorization","Bearer "+os.Getenv("WORKFLOW_NATIVE_TOKEN"))
 res,err:=client.Do(req);if err!=nil{panic(err)};defer res.Body.Close();if res.StatusCode!=200{panic("native operation denied")}
 var reply struct{Result map[string]any};if json.NewDecoder(res.Body).Decode(&reply)!=nil{panic("invalid reply")}
 reply.Result["token"]=os.Getenv("WORKFLOW_NATIVE_TOKEN");b,_:=json.Marshal(reply.Result);fmt.Println(string(b))
}`
	m := Manager{Root: t.TempDir(), Go: goBin}
	v, err := m.Create(Spec{Name: "native", AccountID: "a", Mode: "application-api", Transport: "native", ReadOnly: true, TimeoutSeconds: 5, Operations: []string{"device.read"}, Evidence: []string{"run/event"}, Source: source})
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
	for _, field := range []string{"level", "status"} {
		result, err := m.RunApplication(context.Background(), v.ID, json.RawMessage(fmt.Sprintf(`{"field":%q}`, field)), true, []nativebroker.Operation{op})
		if err != nil {
			t.Fatal(err)
		}
		var got map[string]any
		json.Unmarshal(result.Output, &got)
		if got["token"] != "[REDACTED]" || result.Native == nil || result.Native.Failed || result.Native.Calls["device.read"] != 1 || hits.Load() != 0 {
			t.Fatal(result, string(result.Output))
		}
		if field == "level" && got["value"] != float64(23) || field == "status" && got["value"] != "charging" {
			t.Fatal(got)
		}
	}
	if _, err = m.Run(context.Background(), v.ID, []byte(`{}`), true); err == nil {
		t.Fatal("native workflow ran through HTTP authority")
	}
	if _, err = m.RunApplication(context.Background(), v.ID, []byte(`{}`), false, []nativebroker.Operation{op}); err == nil {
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
		r, e := m.RunApplication(ctx, v.ID, []byte(`{"field":"level"}`), true, []nativebroker.Operation{op})
		if e == nil || r.Native == nil || !r.Native.Failed {
			t.Error("cancellation lost native report", r, e)
		}
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("native callback did not start")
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
		t.Fatal("native callback survived runner")
	}
	if v, _ := m.Get(v.ID); v.Validated {
		t.Fatal("runtime checks promoted without outcome validation")
	}
}

func TestHTTPValidationCannotCarryForgedNativeAudit(t *testing.T) {
	m := Manager{Root: t.TempDir()}
	v, err := m.Create(Spec{Name: "http-check", AccountID: "a", Mode: "http", ReadOnly: true, TimeoutSeconds: 1, AllowedOrigins: []string{"http://127.0.0.1:7320"}, Evidence: []string{"run/event"}, Source: "package main;func main(){}"})
	if err != nil {
		t.Fatal(err)
	}
	v, err = m.RecordValidation(v.ID, Validation{Input: []byte(`{}`), Expected: []byte(`{}`), Actual: []byte(`{}`), Match: true, NativeOutcome: "forged", NativeEvidence: []string{"forged/run"}, Native: &nativebroker.Report{Calls: map[string]int{"forged.native.call": 1}}})
	if err != nil {
		t.Fatal(err)
	}
	if v.Validation[0].Native != nil || v.Validation[0].NativeOutcome != "" || len(v.Validation[0].NativeEvidence) != 0 {
		t.Fatal("HTTP comparison retained an unrelated native audit claim")
	}
}

func TestNativeFailedValidationPreservesPartialEvidence(t *testing.T) {
	m := Manager{Root: t.TempDir()}
	v, err := m.Create(Spec{Name: "native-provenance", AccountID: "a", Mode: "application-api", Transport: "native", ReadOnly: true, TimeoutSeconds: 1, Operations: []string{"android.battery.read"}, Evidence: []string{"discovery/event"}, Source: "package main;func main(){}"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = m.RecordValidation(v.ID, Validation{Input: []byte(`{}`), Match: false, NativeEvidence: []string{"failed-run/before", "failed-run/action"}})
	if err != nil {
		t.Fatal(err)
	}
	runs, err := m.ProtectedRuns("a")
	if err != nil || !runs["failed-run"] {
		t.Fatal("partial native evidence lost retention protection", runs, err)
	}
}
