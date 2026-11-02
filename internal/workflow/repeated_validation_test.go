package workflow

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/broker"
)

func TestRepeatedCaptureValidationContract(t *testing.T) {
	spec := Spec{Mode: "http", Transport: "broker", ReadOnly: true, Evidence: []string{"discovery/event"}}
	cases := []Validation{{Input: []byte(`{"a":1}`), OutcomeEvidence: "first/event"}, {Input: []byte(`{"a":1.0}`), OutcomeEvidence: "second/event"}}
	if err := validateRepeatedCaptureInputs(spec, cases); err != nil {
		t.Fatal(err)
	}
	mutate := func(change func(*Spec, []Validation)) {
		s := spec
		c := append([]Validation(nil), cases...)
		change(&s, c)
		if err := validateRepeatedCaptureInputs(s, c); err == nil {
			t.Fatalf("accepted invalid repeated capture case: %+v %+v", s, c)
		}
	}
	mutate(func(_ *Spec, c []Validation) { c[1].Input = []byte(`{"a":2}`) })
	mutate(func(_ *Spec, c []Validation) { c[1].OutcomeEvidence = "first/other" })
	mutate(func(_ *Spec, c []Validation) { c[1].OutcomeEvidence = "discovery/event" })
	mutate(func(_ *Spec, c []Validation) { c[1].OutcomeEvidence = "second/bad/event" })
	mutate(func(s *Spec, _ []Validation) { s.RequiresAuth = true })
	mutate(func(s *Spec, _ []Validation) { s.Transport = "direct" })
	mutate(func(s *Spec, _ []Validation) { s.ReadOnly = false })
}

func TestSealRechecksRepeatedCaptureRecord(t *testing.T) {
	m := Manager{Root: t.TempDir()}
	v, err := m.Create(Spec{Name: "fixed", AccountID: "a", Mode: "http", Transport: "broker", Operations: []string{"test.read"}, ReadOnly: true, TimeoutSeconds: 5, Evidence: []string{"discovery/event"}, AllowedOrigins: []string{"https://example.com"}, Source: "package main; func main() {}"})
	if err != nil {
		t.Fatal(err)
	}
	dir, err := m.dir(v.ID)
	if err != nil {
		t.Fatal(err)
	}
	binary := []byte("fake-binary-for-record-integrity")
	if err = os.WriteFile(filepath.Join(dir, "program"), binary, 0700); err != nil {
		t.Fatal(err)
	}
	v.Built = true
	v.Validated = true
	v.ValidationKind = "repeated_capture"
	v.BinarySHA256 = hash(binary)
	report := &broker.Report{Calls: map[string]int{"test.read": 1}, Events: []broker.Audit{{Operation: "test.read", Method: "GET", URL: "https://example.com/api", Network: "public", Status: 200, At: time.Now().UTC()}}}
	v.Validation = []Validation{{Input: []byte(`{}`), Expected: []byte(`{"n":1}`), Actual: []byte(`{"n":1}`), Match: true, At: time.Now().UTC(), OutcomeEvidence: "run1/event", Broker: report}, {Input: []byte(`{}`), Expected: []byte(`{"n":1}`), Actual: []byte(`{"n":1}`), Match: true, At: time.Now().UTC(), OutcomeEvidence: "run2/event", Broker: report}}
	for _, tc := range []struct {
		name   string
		modify func(*Version)
	}{
		{"same capture", func(v *Version) { v.Validation[1].OutcomeEvidence = "run1/other" }},
		{"different input", func(v *Version) { v.Validation[1].Input = []byte(`{"x":1}`) }},
		{"discovery capture", func(v *Version) { v.Validation[1].OutcomeEvidence = "discovery/other" }},
		{"mismatched output", func(v *Version) { v.Validation[1].Actual = []byte(`{"n":2}`) }},
		{"unknown kind", func(v *Version) { v.ValidationKind = "unexpected" }},
		{"old record", func(v *Version) { v.Validation[1].At = v.Created.Add(-time.Second) }},
		{"missing broker report", func(v *Version) { v.Validation[1].Broker = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			copy := v
			copy.Validation = append([]Validation(nil), v.Validation...)
			tc.modify(&copy)
			if err := m.save(copy); err != nil {
				t.Fatal(err)
			}
			if _, err := m.Seal(v.ID); err == nil {
				t.Fatal("invalid record sealed")
			}
		})
	}
	if err = m.save(v); err != nil {
		t.Fatal(err)
	}
	if _, err = m.Seal(v.ID); err != nil {
		t.Fatalf("valid record refused: %v", err)
	}
}

func TestRecordValidationDoesNotMixRepeatedAndDistinctInputCases(t *testing.T) {
	m := Manager{Root: t.TempDir()}
	v, err := m.Create(Spec{Name: "fixed", AccountID: "a", Mode: "http", Transport: "broker", Operations: []string{"test.read"}, ReadOnly: true, TimeoutSeconds: 5, Evidence: []string{"discovery/event"}, AllowedOrigins: []string{"https://example.com"}, Source: "package main; func main() {}"})
	if err != nil {
		t.Fatal(err)
	}
	v.ValidationKind = "repeated_capture"
	v.Validation = []Validation{{Input: []byte(`{}`), Expected: []byte(`1`), Actual: []byte(`1`), Match: true, OutcomeEvidence: "one/event"}, {Input: []byte(`{}`), Expected: []byte(`1`), Actual: []byte(`1`), Match: true, OutcomeEvidence: "two/event"}}
	v.Validated = true
	if err = m.save(v); err != nil {
		t.Fatal(err)
	}
	v, err = m.RecordValidation(v.ID, Validation{Input: []byte(`{"x":1}`), Expected: []byte(`1`), Actual: []byte(`1`), Match: true})
	if err != nil || v.Validated || v.ValidationKind != "" || len(v.Validation) != 1 {
		t.Fatalf("validation modes mixed: %+v %v", v, err)
	}
}

func TestRealRepeatedCaptureBrokerValidationAndSeal(t *testing.T) {
	goBin := os.Getenv("WORKFLOW_TEST_GO")
	if goBin == "" || (runtime.GOOS != "darwin" && (runtime.GOOS != "linux" || os.Getenv("WORKFLOW_LINUX_SANDBOX_TEST") != "1")) {
		t.Skip("requires real compiler and sandbox")
	}
	var fail atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{"value":5}`))
	}))
	defer server.Close()
	source := `package main
import("bytes";"context";"encoding/base64";"encoding/json";"net";"net/http";"os")
func main(){client:=&http.Client{};if socket:=os.Getenv("WORKFLOW_BROKER_SOCKET");socket!=""{client.Transport=&http.Transport{DialContext:func(ctx context.Context,_,_ string)(net.Conn,error){return (&net.Dialer{}).DialContext(ctx,"unix",socket)}}};b,_:=json.Marshal(map[string]any{"operation":"test.read"});r,_:=http.NewRequest("POST",os.Getenv("WORKFLOW_BROKER_URL")+"/v1/request",bytes.NewReader(b));r.Header.Set("Authorization","Bearer "+os.Getenv("WORKFLOW_BROKER_TOKEN"));resp,err:=client.Do(r);if err!=nil{panic(err)};defer resp.Body.Close();var out struct{Body string ` + "`json:\"body_base64\"`" + `};if json.NewDecoder(resp.Body).Decode(&out)!=nil{panic("decode")};data,err:=base64.StdEncoding.DecodeString(out.Body);if err!=nil{panic(err)};os.Stdout.Write(data)}`
	m := Manager{Root: t.TempDir(), Go: goBin}
	v, err := m.Create(Spec{Name: "fixed", AccountID: "a", Mode: "http", Transport: "broker", Operations: []string{"test.read"}, ReadOnly: true, TimeoutSeconds: 5, Evidence: []string{"discovery/event"}, AllowedOrigins: []string{server.URL}, Source: source})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.Build(context.Background(), v.ID); err != nil {
		t.Fatal(err)
	}
	rules := []broker.Rule{{ID: "test.read", URL: server.URL + "/read", Method: "GET", Network: "loopback", ReadOnly: true, MaxCalls: 1, MaxResponseBytes: 1024}}
	cases := []Validation{{Input: json.RawMessage(`{}`), Expected: json.RawMessage(`{"value":5}`), OutcomeEvidence: "first/event"}, {Input: json.RawMessage(`{}`), Expected: json.RawMessage(`{"value":5}`), OutcomeEvidence: "second/event"}}
	if _, err = m.ValidateAuthorized(context.Background(), v.ID, cases, "", rules); err == nil {
		t.Fatal("default accepted duplicate inputs")
	}
	v, err = m.ValidateRepeatedAuthorized(context.Background(), v.ID, cases, "", rules)
	if err != nil || !v.Validated || v.ValidationKind != "repeated_capture" {
		t.Fatalf("repeated validation: %+v %v", v.Validation, err)
	}
	if _, err = m.Seal(v.ID); err != nil {
		t.Fatalf("seal: %v", err)
	}
	if _, err = m.RunAuthorized(context.Background(), v.ID, json.RawMessage(`{}`), false, "", rules); err != nil {
		t.Fatalf("run: %v", err)
	}
	fail.Store(true)
	if _, err = m.RunAuthorized(context.Background(), v.ID, json.RawMessage(`{}`), false, "", rules); err == nil {
		t.Fatal("failed broker read accepted on routine run")
	}
	fail.Store(false)
	constant := `package main; import "fmt"; func main() { fmt.Print(` + "`" + `{"value":5}` + "`" + `) }`
	noRead, err := m.Create(Spec{Name: "constant", AccountID: "a", Mode: "http", Transport: "broker", Operations: []string{"test.read"}, ReadOnly: true, TimeoutSeconds: 5, Evidence: []string{"discovery/event"}, AllowedOrigins: []string{server.URL}, Source: constant})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.Build(context.Background(), noRead.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = m.ValidateRepeatedAuthorized(context.Background(), noRead.ID, cases, "", rules); err == nil {
		t.Fatal("constant-output workflow validated without a broker read")
	}
	// A version selected before this check may already have been sealed. Its
	// next run must still fail closed when the saved program makes no request.
	legacy, err := m.Get(noRead.ID)
	if err != nil {
		t.Fatal(err)
	}
	legacy.Validated = true
	legacy.ValidationKind = "repeated_capture"
	legacy.SealedAt = time.Now().UTC()
	if err = m.save(legacy); err != nil {
		t.Fatal(err)
	}
	if _, err = m.RunAuthorized(context.Background(), noRead.ID, json.RawMessage(`{}`), false, "", rules); err == nil {
		t.Fatal("previously selected constant-output workflow ran without a broker read")
	}
}
