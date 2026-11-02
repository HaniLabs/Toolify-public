package workflow

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/broker"
)

func TestProjectedInputsAndBrokerAudit(t *testing.T) {
	spec := Spec{Mode: "http", Transport: "broker", ReadOnly: true, Operations: []string{"weather.read"}, AllowedOrigins: []string{"https://example.com"}, JSONOutcomePolicySHA256: strings.Repeat("a", 64), Evidence: []string{"discovery/event"}}
	cases := []Validation{{Input: json.RawMessage(`{"city":"Boston"}`), OutcomeEvidence: "first/event"}, {Input: json.RawMessage(`{"city":"Paris"}`), OutcomeEvidence: "first/another"}}
	if err := validateProjectedInputs(spec, cases); err != nil {
		t.Fatal(err)
	}
	mutations := []struct {
		name  string
		apply func(*Spec, []Validation)
	}{
		{"same input", func(_ *Spec, c []Validation) { c[1].Input = c[0].Input }},
		{"same reference", func(_ *Spec, c []Validation) { c[1].OutcomeEvidence = c[0].OutcomeEvidence }},
		{"discovery evidence", func(_ *Spec, c []Validation) { c[1].OutcomeEvidence = "discovery/event2" }},
		{"missing policy hash", func(s *Spec, _ []Validation) { s.JSONOutcomePolicySHA256 = "" }},
		{"uppercase policy hash", func(s *Spec, _ []Validation) { s.JSONOutcomePolicySHA256 = strings.Repeat("A", 64) }},
		{"authenticated", func(s *Spec, _ []Validation) { s.RequiresAuth = true }},
		{"multiple operations", func(s *Spec, _ []Validation) { s.Operations = []string{"weather.read", "weather.extra"} }},
	}
	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			s := spec
			cs := append([]Validation(nil), cases...)
			tc.apply(&s, cs)
			if err := validateProjectedInputs(s, cs); err == nil {
				t.Fatal("accepted invalid case")
			}
		})
	}
	audit := broker.Report{Calls: map[string]int{"weather.read": 1}, Events: []broker.Audit{{Operation: "weather.read", URL: "https://example.com/forecast", Method: "GET", Network: "public", Status: 200, At: time.Now()}}}
	if err := checkProjectedBrokerReport(spec, &audit); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		apply func(*broker.Report)
	}{
		{"no calls", func(r *broker.Report) { r.Calls = map[string]int{} }},
		{"wrong operation", func(r *broker.Report) { r.Events[0].Operation = "other" }},
		{"wrong origin", func(r *broker.Report) { r.Events[0].URL = "https://other.example/forecast" }},
		{"upstream error", func(r *broker.Report) { r.Events[0].Status = 500 }},
		{"denied", func(r *broker.Report) { r.Denied = 1 }},
		{"omitted", func(r *broker.Report) { r.Omitted = 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := audit
			r.Events = append([]broker.Audit(nil), audit.Events...)
			tc.apply(&r)
			if err := checkProjectedBrokerReport(spec, &r); err == nil {
				t.Fatal("accepted invalid broker report")
			}
		})
	}
}

func TestRealProjectedValidationAndRelease(t *testing.T) {
	goBin := os.Getenv("WORKFLOW_TEST_GO")
	if goBin == "" || (runtime.GOOS != "darwin" && (runtime.GOOS != "linux" || os.Getenv("WORKFLOW_LINUX_SANDBOX_TEST") != "1")) {
		t.Skip("requires real compiler and sandbox")
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"value": r.URL.Query().Get("q")})
	}))
	defer server.Close()
	source := `package main
import("bytes";"context";"encoding/base64";"encoding/json";"net";"net/http";"os")
func main(){var in struct{Q string ` + "`json:\"q\"`" + `};if json.NewDecoder(os.Stdin).Decode(&in)!=nil{panic("input")};client:=&http.Client{};if socket:=os.Getenv("WORKFLOW_BROKER_SOCKET");socket!=""{client.Transport=&http.Transport{DialContext:func(ctx context.Context,_,_ string)(net.Conn,error){return (&net.Dialer{}).DialContext(ctx,"unix",socket)}}};b,_:=json.Marshal(map[string]any{"operation":"weather.read","query":map[string]string{"q":in.Q}});req,_:=http.NewRequest("POST",os.Getenv("WORKFLOW_BROKER_URL")+"/v1/request",bytes.NewReader(b));req.Header.Set("Authorization","Bearer "+os.Getenv("WORKFLOW_BROKER_TOKEN"));resp,err:=client.Do(req);if err!=nil{panic(err)};defer resp.Body.Close();var out struct{Status int ` + "`json:\"status\"`" + `; Body string ` + "`json:\"body_base64\"`" + `};if json.NewDecoder(resp.Body).Decode(&out)!=nil||out.Status!=200{panic("broker")};data,err:=base64.StdEncoding.DecodeString(out.Body);if err!=nil{panic(err)};os.Stdout.Write(data)}`
	m := Manager{Root: t.TempDir(), Go: goBin}
	spec := Spec{Name: "weather", AccountID: "a", Mode: "http", Transport: "broker", ReadOnly: true, Operations: []string{"weather.read"}, AllowedOrigins: []string{server.URL}, Evidence: []string{"discovery/event"}, JSONOutcomePolicySHA256: strings.Repeat("a", 64), TimeoutSeconds: 10, Source: source}
	v, err := m.Create(spec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.Build(context.Background(), v.ID); err != nil {
		t.Fatal(err)
	}
	rules := []broker.Rule{{ID: "weather.read", URL: server.URL + "/read", Method: "GET", Network: "loopback", ReadOnly: true, MaxCalls: 1, MaxResponseBytes: 1024, Query: map[string]broker.Parameter{"q": {Required: true, MaxBytes: 32}}}}
	bind := func(input json.RawMessage, r []broker.Rule) ([]broker.Rule, error) {
		var v struct {
			Q string `json:"q"`
		}
		if err := json.Unmarshal(input, &v); err != nil {
			return nil, err
		}
		p := r[0].Query["q"]
		p.Pattern = regexp.QuoteMeta(v.Q)
		r[0].Query["q"] = p
		return r, nil
	}
	cases := []Validation{{Input: json.RawMessage(`{"q":"Boston"}`), Expected: json.RawMessage(`{"value":"Boston"}`), OutcomeEvidence: "fresh/first"}, {Input: json.RawMessage(`{"q":"Paris"}`), Expected: json.RawMessage(`{"value":"Paris"}`), OutcomeEvidence: "fresh/second"}}
	badAuthority := func(_ json.RawMessage, r []broker.Rule) ([]broker.Rule, error) {
		r[0].URL = server.URL + "/other"
		return r, nil
	}
	if _, err = m.ValidateProjectedAuthorized(context.Background(), v.ID, cases, rules, badAuthority); err == nil {
		t.Fatal("projected binder changed fixed endpoint")
	}
	wrongQuery := func(_ json.RawMessage, r []broker.Rule) ([]broker.Rule, error) {
		p := r[0].Query["q"]
		p.Pattern = "wrong"
		r[0].Query["q"] = p
		return r, nil
	}
	if _, err = m.ValidateProjectedAuthorized(context.Background(), v.ID, cases, rules, wrongQuery); err == nil {
		t.Fatal("broker accepted Go request outside bound query")
	}
	if rules[0].Query["q"].Pattern != "" {
		t.Fatal("binder mutated original environment rule")
	}
	v, err = m.ValidateProjectedAuthorized(context.Background(), v.ID, cases, rules, bind)
	if err != nil || !v.Validated || v.ValidationKind != "projected_json" {
		t.Fatalf("projected validation: %+v %v", v.Validation, err)
	}
	v.Validation[0].Broker.Denied = 1
	if err = m.save(v); err != nil {
		t.Fatal(err)
	}
	if _, err = m.Seal(v.ID); err == nil {
		t.Fatal("sealed tampered projected broker report")
	}
	v.Validation[0].Broker.Denied = 0
	if err = m.save(v); err != nil {
		t.Fatal(err)
	}
	if _, err = m.Seal(v.ID); err != nil {
		t.Fatal(err)
	}
	bound, err := bind(cases[0].Input, rules)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.RunAuthorized(context.Background(), v.ID, cases[0].Input, false, "", bound); err != nil {
		t.Fatal(err)
	}
}
