//go:build darwin

package service

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/collector"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/storage"
)

func configureHTTPTestService(s *Service, root string) {
	s.AndroidPython = filepath.Join(root, "work/android/venv/bin/python")
	s.AndroidBridge = filepath.Join(root, "integrations/android/bridge.py")
	s.HTTPNetworkPython = filepath.Join(root, "work/mitmproxy/venv/bin/python")
	s.HTTPNetworkHelper = filepath.Join(root, "integrations/network/mitm_capture.py")
}
func TestHTTPCaptureCrashChild(t *testing.T) {
	phase := os.Getenv("WORKFLOW_HTTP_CRASH_CHILD")
	if phase == "" {
		t.Skip("child only")
	}
	root, state := os.Getenv("WORKFLOW_HTTP_CRASH_ROOT"), os.Getenv("WORKFLOW_HTTP_CRASH_STATE")
	s, e := New(state, "missing-go", "missing-cua")
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	configureHTTPTestService(s, root)
	s.httpCaptureBoundary = func(run, at string) {
		if at != phase {
			return
		}
		if e := storage.WriteJSON(filepath.Join(state, "boundary.json"), map[string]string{"run_id": run, "phase": phase}); e != nil {
			t.Fatal(e)
		}
		for {
			time.Sleep(time.Second)
		}
	}
	env := httpCaptureEnv()
	env.AndroidHTTPProxy.Address = "10.0.2.2:" + os.Getenv("WORKFLOW_HTTP_CRASH_PORT")
	raw, _ := json.Marshal(env)
	var config map[string]any
	json.Unmarshal(raw, &config)
	if _, e = s.Call(context.Background(), "owner", "environment.put", config); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Call(context.Background(), "owner", "account.put", map[string]any{"id": "net", "environment_id": "net"}); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Call(context.Background(), "owner", "capture.start", map[string]any{"account_id": "net"}); e != nil {
		t.Fatal(e)
	}
	t.Fatal("boundary not reached")
}
func TestHTTPCaptureRealCrashRecovery(t *testing.T) {
	if os.Getenv("WORKFLOW_TEST_HTTP_CRASH") != "1" {
		t.Skip("explicit real helper/coordinator crash test")
	}
	root, _ := filepath.Abs("../..")
	base, e := os.MkdirTemp(filepath.Join(root, "work"), "http-product-crash-")
	if e != nil {
		t.Fatal(e)
	}
	report := map[string]any{"passed": false, "state_directory": base, "cases": []map[string]any{}, "android_runtime_started": false}
	defer func() { storage.WriteJSON(filepath.Join(root, "outputs/android-http-capture-crash.json"), report) }()
	for _, phase := range []string{"prepared", "owned", "ready"} {
		state := filepath.Join(base, phase)
		os.MkdirAll(state, 0700)
		listener, e := net.Listen("tcp4", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		port := listener.Addr().(*net.TCPAddr).Port
		listener.Close()
		log, e := os.Create(filepath.Join(state, "child.log"))
		if e != nil {
			t.Fatal(e)
		}
		cmd := exec.Command(os.Args[0], "-test.run=^TestHTTPCaptureCrashChild$", "-test.v")
		cmd.Env = append(os.Environ(), "WORKFLOW_HTTP_CRASH_CHILD="+phase, "WORKFLOW_HTTP_CRASH_ROOT="+root, "WORKFLOW_HTTP_CRASH_STATE="+state, "WORKFLOW_HTTP_CRASH_PORT="+strconv.Itoa(port))
		cmd.Stdout = log
		cmd.Stderr = log
		if e = cmd.Start(); e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait(); log.Close() })
		var boundary map[string]string
		deadline := time.Now().Add(35 * time.Second)
		for time.Now().Before(deadline) {
			raw, e := os.ReadFile(filepath.Join(state, "boundary.json"))
			if e == nil && json.Unmarshal(raw, &boundary) == nil {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if boundary["run_id"] == "" {
			t.Fatal("missing crash boundary", state)
		}
		raw, _ := os.ReadFile(filepath.Join(state, "state.json"))
		var saved State
		if json.Unmarshal(raw, &saved) != nil {
			t.Fatal("invalid checkpoint")
		}
		run := boundary["run_id"]
		checkpoint := saved.Captures[run].HTTPObserver
		if checkpoint == nil || checkpoint.Closed || (phase == "prepared") != (checkpoint.Helper == nil) {
			t.Fatal("invalid preparation phase", checkpoint)
		}
		if e = cmd.Process.Kill(); e != nil {
			t.Fatal(e)
		}
		cmd.Wait()
		log.Close()
		deadline = time.Now().Add(15 * time.Second)
		if checkpoint.Helper != nil {
			for time.Now().Before(deadline) && collector.VerifyHTTPProxyProcessAbsent(context.Background(), *checkpoint.Helper) != nil {
				time.Sleep(50 * time.Millisecond)
			}
			if e = collector.VerifyHTTPProxyProcessAbsent(context.Background(), *checkpoint.Helper); e != nil {
				t.Fatal(e)
			}
		}
		s, e := New(state, "missing-go", "missing-cua")
		if e != nil {
			t.Fatal(e)
		}
		configureHTTPTestService(s, root)
		if _, e = s.Call(context.Background(), "owner", "capture.start", map[string]any{"account_id": "net"}); e == nil {
			s.Close()
			t.Fatal("restart lost cleanup fence")
		}
		v, e := s.Call(context.Background(), "owner", "capture.verify_cleanup", map[string]any{"account_id": "net", "run_id": run})
		if e != nil {
			s.Close()
			t.Fatal(e)
		}
		record := v.(CaptureRecord)
		if record.cleanupUnresolved() || record.State != "interrupted" || record.HTTPObserver == nil || !record.HTTPObserver.Closed {
			s.Close()
			t.Fatal("cleanup receipt invalid", record)
		}
		s.Close()
		report["cases"] = append(report["cases"].([]map[string]any), map[string]any{"phase": phase, "run_id": run, "helper_absent_or_never_admitted": true, "restart_fenced": true, "owner_cleanup_verified": true, "original_interruption_preserved": true})
	}
	report["passed"] = true
}
