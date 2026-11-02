package workflow

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestSandboxRejectsNetworkAndCancellation(t *testing.T) {
	goBin := os.Getenv("WORKFLOW_TEST_GO")
	if goBin == "" || runtime.GOOS != "darwin" {
		t.Skip("requires macOS integration environment")
	}
	outside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("forbidden destination reached") }))
	defer outside.Close()
	m := Manager{Root: t.TempDir(), Go: goBin}
	s := Spec{Name: "constraints", AccountID: "a", Mode: "http", ReadOnly: true, TimeoutSeconds: 2, Evidence: []string{"run/event"}, AllowedOrigins: []string{"http://127.0.0.1:7320"}, Source: `package main
import("encoding/json";"net/http";"os";"time")
func main(){var in struct{URL string};json.NewDecoder(os.Stdin).Decode(&in);if in.URL=="wait"{time.Sleep(30*time.Second)};c:=&http.Client{Timeout:time.Second};_,e:=c.Get(in.URL);json.NewEncoder(os.Stdout).Encode(map[string]any{"network_denied":e!=nil})}`}
	v, e := m.Create(s)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = m.Build(context.Background(), v.ID); e != nil {
		t.Fatal(e)
	}
	input, _ := json.Marshal(map[string]any{"URL": outside.URL})
	r, e := m.Run(context.Background(), v.ID, input, true)
	if e != nil || !strings.Contains(string(r.Output), `"network_denied":true`) {
		t.Fatal(string(r.Output), e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(100 * time.Millisecond); cancel() }()
	start := time.Now()
	if _, e = m.Run(ctx, v.ID, json.RawMessage(`{"URL":"wait"}`), true); e == nil || time.Since(start) > 3*time.Second {
		t.Fatal("cancellation failed", e)
	}
}
func TestKnownSessionSecretsNeverReachResults(t *testing.T) {
	s := `{"cookie":"session=secret-value; other=another-value","identity":"alice"}`
	got := scrubSession(`{"value":"secret-value","header":"session=secret-value; other=another-value"}`, s)
	if strings.Contains(got, "secret-value") || strings.Contains(got, "another-value") || !json.Valid([]byte(got)) {
		t.Fatal(got)
	}
}
