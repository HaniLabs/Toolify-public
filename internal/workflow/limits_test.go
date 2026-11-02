package workflow

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/broker"
)

func TestCPUAdmission(t *testing.T) {
	m := Manager{Root: t.TempDir()}
	s := Spec{Name: "budget", AccountID: "a", Mode: "http", ReadOnly: true, TimeoutSeconds: 5, Evidence: []string{"run/event"}, AllowedOrigins: []string{"http://127.0.0.1:7320"}, Source: "package main;func main(){}"}
	for _, invalid := range []int{-1, 6, 121} {
		s.CPUSeconds = invalid
		if _, err := m.Create(s); err == nil {
			t.Fatalf("accepted CPU limit %d", invalid)
		}
	}
	for _, valid := range []int{0, 1, 5} {
		s.CPUSeconds = valid
		v, err := m.Create(s)
		if err != nil {
			t.Fatal(err)
		}
		loaded, err := m.Get(v.ID)
		if err != nil || loaded.Spec.CPUSeconds != valid {
			t.Fatal("CPU budget not persisted", err)
		}
	}
}

func TestRealProcessBudgets(t *testing.T) {
	goBin := os.Getenv("WORKFLOW_TEST_GO")
	if goBin == "" || runtime.GOOS != "darwin" {
		t.Skip("requires real macOS compiler and sandbox")
	}
	// Shell metacharacters are deliberately part of the executable path.
	m := Manager{Root: filepath.Join(t.TempDir(), "literal ' $() `path`"), Go: goBin}
	s := Spec{Name: "budget", AccountID: "a", Mode: "http", ReadOnly: true, TimeoutSeconds: 10, CPUSeconds: 1, Evidence: []string{"run/event"}, AllowedOrigins: []string{"http://127.0.0.1:7320"}, Source: `package main
import("encoding/json";"os";"time")
func main(){var in struct{Mode string};json.NewDecoder(os.Stdin).Decode(&in)
switch in.Mode {
case "cpu":for {}
case "parallel":for i:=0;i<3;i++{go func(){for{}}()};for{}
case "sleep":time.Sleep(30*time.Second)
case "files":files:=[]*os.File{};for len(files)<512{f,e:=os.Open("/dev/null");if e!=nil{break};files=append(files,f)};json.NewEncoder(os.Stdout).Encode(map[string]int{"open":len(files)});return
}
json.NewEncoder(os.Stdout).Encode(map[string]bool{"ok":true})}`}
	v, err := m.Create(s)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.Build(context.Background(), v.ID); err != nil {
		t.Fatal(err)
	}
	check := func(r Result) {
		t.Helper()
		if r.Execution == nil || !r.Execution.LimitsApplied || r.Execution.CPUSeconds != 1 || r.Execution.OpenFiles != 128 || r.Execution.CoreBytes != 0 {
			t.Fatalf("missing enforced resource report: %+v", r.Execution)
		}
	}
	start := time.Now()
	r, err := m.Run(context.Background(), v.ID, json.RawMessage(`{"mode":"cpu"}`), true)
	check(r)
	t.Logf("CPU exhaustion: report=%+v error=%v", r.Execution, err)
	if err == nil || !r.Execution.CPUExceeded || r.Execution.Signal != "killed" || r.Execution.ContextError != "" || time.Since(start) >= 8*time.Second || r.Execution.UserCPUMS+r.Execution.SystemCPUMS < 900 {
		t.Fatal("CPU limit did not stop process before wall timeout", r, err)
	}
	r, err = m.Run(context.Background(), v.ID, json.RawMessage(`{"mode":"files"}`), true)
	check(r)
	var result struct{ Open int }
	if err != nil || json.Unmarshal(r.Output, &result) != nil || result.Open < 64 || result.Open >= 128 {
		t.Fatal("descriptor limit did not bound opens", string(r.Output), err)
	}
	t.Logf("file exhaustion: %s", r.Output)
	start = time.Now()
	r, err = m.Run(context.Background(), v.ID, json.RawMessage(`{"mode":"parallel"}`), true)
	check(r)
	if err == nil || !r.Execution.CPUExceeded || r.Execution.ContextError != "" || time.Since(start) >= 8*time.Second {
		t.Fatal("parallel CPU usage not enforced", r, err)
	}
	t.Logf("parallel exhaustion: report=%+v", r.Execution)
	// A deadline that has already expired must refuse before claiming that the
	// launcher applied resource limits. No child should run in this case.
	expired, cancelExpired := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancelExpired()
	r, err = m.Run(expired, v.ID, json.RawMessage(`{"mode":"sleep"}`), true)
	if !errors.Is(err, context.DeadlineExceeded) || r.Execution == nil || r.Execution.LimitsApplied {
		t.Fatal("expired deadline did not refuse before launch", r, err)
	}

	// Observe a request made by a sandboxed child before canceling it. A fixed
	// delay after starting Run can expire while the launcher is still starting
	// on a busy host, which tests a different path and has no limit receipt.
	ready := make(chan struct{}, 1)
	fixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/ready" {
			http.Error(w, "unexpected request", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
		select {
		case ready <- struct{}{}:
		default:
		}
	}))
	defer fixture.Close()
	probe := s
	probe.Name = "cancel-ready"
	probe.Transport = "broker"
	probe.Operations = []string{"fixture.ready"}
	probe.AllowedOrigins = []string{fixture.URL}
	probe.TimeoutSeconds = 30
	probe.Source = `package main
import("bytes";"net/http";"os";"time")
func main(){req,e:=http.NewRequest("POST",os.Getenv("WORKFLOW_BROKER_URL")+"/v1/request",bytes.NewBufferString(` + "`" + `{"operation":"fixture.ready"}` + "`" + `));if e!=nil{panic(e)};req.Header.Set("Authorization","Bearer "+os.Getenv("WORKFLOW_BROKER_TOKEN"));resp,e:=http.DefaultClient.Do(req);if e!=nil{panic(e)};resp.Body.Close();if resp.StatusCode!=200{panic("broker refused")};time.Sleep(30*time.Second)}`
	probeVersion, err := m.Create(probe)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.Build(context.Background(), probeVersion.ID); err != nil {
		t.Fatal(err)
	}
	type runResult struct {
		result Result
		err    error
	}
	finished := make(chan runResult, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rules := []broker.Rule{{ID: "fixture.ready", URL: fixture.URL + "/ready", Method: "GET", Network: "loopback", ReadOnly: true, MaxCalls: 1, MaxResponseBytes: 1024}}
	go func() {
		result, runErr := m.RunAuthorized(ctx, probeVersion.ID, json.RawMessage(`{}`), true, "", rules)
		finished <- runResult{result, runErr}
	}()
	select {
	case <-ready:
		cancel()
	case done := <-finished:
		t.Fatalf("sandboxed child exited before readiness: %+v %v", done.result, done.err)
	case <-time.After(25 * time.Second):
		cancel()
		select {
		case <-finished:
		case <-time.After(15 * time.Second):
			t.Fatal("unready workflow did not stop after cancellation")
		}
		t.Fatal("sandboxed child did not reach readiness before timeout")
	}
	select {
	case done := <-finished:
		check(done.result)
		if done.err == nil || done.result.Execution.ContextError != context.Canceled.Error() {
			t.Fatal("in-flight cancellation missing", done.result, done.err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("canceled workflow did not stop")
	}
	// A prior exhausted child must not reduce the host's limits or poison runs.
	r, err = m.Run(context.Background(), v.ID, json.RawMessage(`{}`), true)
	check(r)
	if err != nil || !strings.Contains(string(r.Output), `"ok":true`) {
		t.Fatal("ordinary run after exhausted children", r, err)
	}
}

func TestInheritedKernelLimits(t *testing.T) {
	if ExecutionResources()["available"] != true {
		t.Skip("requires supported macOS CPU monitor")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	// This tests the trusted launch protocol, not Seatbelt authority (which is
	// covered by real workflow tests). A child shell independently reads the
	// inherited kernel values and tries to raise the hard limits.
	cmd := limitedCommand(ctx, 1, "(version 1)(allow default)", "/bin/sh")
	cmd.Env = []string{"LANG=C", "TZ=UTC"}
	cmd.Stdin = strings.NewReader(`set -eu
[ "$(ulimit -H -t)" = 1 ]
[ "$(ulimit -S -t)" = 1 ]
[ "$(ulimit -H -n)" = 128 ]
[ "$(ulimit -S -n)" = 128 ]
[ "$(ulimit -H -c)" = 0 ]
[ "$(ulimit -S -c)" = 0 ]
if ulimit -H -S -t 120 2>/dev/null; then exit 42; fi
if ulimit -H -S -n 256 2>/dev/null; then exit 43; fi
printf verified
`)
	var out bytes.Buffer
	cmd.Stdout = &out
	r, err := runLimited(ctx, cmd, 1, 3, 256)
	if err != nil || !r.LimitsApplied || out.String() != "verified" {
		t.Fatal(r, out.String(), err)
	}
}

func TestLimitSetupFailsClosed(t *testing.T) {
	if ExecutionResources()["available"] != true {
		t.Skip("requires supported macOS CPU monitor")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	// An impossible negative CPU limit must stop the constant launcher before
	// even attempting to invoke sandbox-exec or the target.
	cmd := limitedCommand(ctx, -1, "invalid policy", "/missing-program")
	cmd.Env = []string{"LANG=C", "TZ=UTC"}
	r, err := runLimited(ctx, cmd, -1, 3, 256)
	if err == nil || r.LimitsApplied || !strings.Contains(err.Error(), "resource limit setup failed") {
		t.Fatal(r, err)
	}
}

func TestWorkflowOutputCopyCannotBypassLimit(t *testing.T) {
	out := &limitedBuffer{Max: 8}
	_, err := io.Copy(out, struct{ io.Reader }{strings.NewReader(strings.Repeat("x", 32))})
	if err == nil || out.Len() > 8 {
		t.Fatalf("output cap bypassed: %v bytes=%d", err, out.Len())
	}
}
