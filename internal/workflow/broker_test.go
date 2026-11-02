package workflow

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/broker"
)

func TestRealBrokerOnlySandboxAndCredentialIsolation(t *testing.T) {
	goBin := os.Getenv("WORKFLOW_TEST_GO")
	if goBin == "" || (runtime.GOOS != "darwin" && (runtime.GOOS != "linux" || os.Getenv("WORKFLOW_LINUX_SANDBOX_TEST") != "1")) {
		t.Skip("requires real macOS compiler/sandbox")
	}
	var directHits atomic.Int32
	var expired atomic.Bool
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/catalog" || r.Header.Get("Cookie") != "sid=credential-secret" {
			directHits.Add(1)
			http.Error(w, "unexpected direct request", 403)
			return
		}
		if expired.Load() {
			http.Error(w, "expired", 401)
			return
		}
		fmt.Fprintf(w, `{"query":%q}`, r.URL.Query().Get("q"))
	}))
	defer upstream.Close()
	source := `package main
import("context";"net";"bytes";"encoding/base64";"encoding/json";"net/http";"os";"time")
func main(){var input map[string]string;json.NewDecoder(os.Stdin).Decode(&input)
 client:=&http.Client{Timeout:time.Second}
 _,directErr:=client.Get("` + upstream.URL + `/forbidden")
 if directErr==nil || os.Getenv("WORKFLOW_SESSION_JSON")!="" {panic("authority leaked")}
 if socket:=os.Getenv("WORKFLOW_BROKER_SOCKET");socket!=""{client.Transport=&http.Transport{DialContext:func(ctx context.Context,_,_ string)(net.Conn,error){return (&net.Dialer{}).DialContext(ctx,"unix",socket)}}}
 data,_:=json.Marshal(map[string]any{"operation":"catalog.lookup","query":map[string]string{"q":input["query"]}})
 request,_:=http.NewRequest("POST",os.Getenv("WORKFLOW_BROKER_URL")+"/v1/request",bytes.NewReader(data));request.Header.Set("Authorization","Bearer "+os.Getenv("WORKFLOW_BROKER_TOKEN"))
 response,err:=client.Do(request);if err!=nil {panic(err)};defer response.Body.Close();if response.StatusCode!=200 {panic("broker denied")}
 var result struct{Body string ` + "`json:\"body_base64\"`" + `};json.NewDecoder(response.Body).Decode(&result);body,_:=base64.StdEncoding.DecodeString(result.Body);os.Stdout.Write(body)
}`
	m := Manager{Root: t.TempDir(), Go: goBin}
	v, err := m.Create(Spec{Name: "broker-check", AccountID: "a", Mode: "http", Transport: "broker", Operations: []string{"catalog.lookup"}, ReadOnly: true, RequiresAuth: true, TimeoutSeconds: 5, Evidence: []string{"run/event"}, AllowedOrigins: []string{upstream.URL}, Source: source})
	if err != nil {
		t.Fatal(err)
	}
	if v, err = m.Build(context.Background(), v.ID); err != nil {
		t.Fatal(err)
	}
	session, _ := json.Marshal(map[string]string{"cookie": "sid=credential-secret", "origin": upstream.URL})
	rules := []broker.Rule{{ID: "catalog.lookup", URL: upstream.URL + "/catalog", Method: "GET", Network: "loopback", ReadOnly: true, Auth: true, MaxCalls: 1, MaxResponseBytes: 1024, Query: map[string]broker.Parameter{"q": {Required: true, MaxBytes: 12}}}}
	cases := []Validation{{Input: json.RawMessage(`{"query":"blue"}`), Expected: json.RawMessage(`{"query":"blue"}`)}, {Input: json.RawMessage(`{"query":"green"}`), Expected: json.RawMessage(`{"query":"green"}`)}}
	v, err = m.ValidateAuthorized(context.Background(), v.ID, cases, string(session), rules)
	if err != nil || !v.Validated {
		t.Fatal(v.Validation, err)
	}
	if v.Validation[0].Broker.Calls["catalog.lookup"] != 1 || directHits.Load() != 0 {
		t.Fatal(v.Validation, directHits.Load())
	}
	expired.Store(true)
	result, err := m.RunAuthorized(context.Background(), v.ID, json.RawMessage(`{"query":"red"}`), false, string(session), rules)
	if err == nil || !strings.HasPrefix(err.Error(), "needs-sign-in:") || result.Broker == nil {
		t.Fatal("401 did not preserve audit and require sign-in", result, err)
	}

	if _, err = m.RunSession(context.Background(), v.ID, json.RawMessage(`{"query":"red"}`), false, string(session)); err == nil {
		t.Fatal("broker ran without authority")
	}
}
