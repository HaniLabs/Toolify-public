//go:build linux && (arm64 || amd64)

package linuxsandbox

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestSandboxHelper(t *testing.T) {
	if os.Getenv("WORKFLOW_TEST_CHILD") != "1" {
		return
	}
	mode := os.Getenv("WORKFLOW_TEST_MODE")
	switch mode {
	case "probe":
		checks := map[string]bool{}
		_, e := os.ReadFile("/etc/passwd")
		checks["host_file_denied"] = e != nil
		_, e = os.ReadFile(os.Getenv("WORKFLOW_SECRET_PATH"))
		checks["private_file_denied"] = e != nil
		e = os.WriteFile("/escape", []byte("x"), 0600)
		checks["root_write_denied"] = e != nil
		f, e := os.OpenFile("/program", os.O_WRONLY, 0)
		checks["program_write_denied"] = e != nil
		if f != nil {
			f.Close()
		}
		socket, e := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
		checks["tcp_denied"] = e != nil
		if socket >= 0 {
			syscall.Close(socket)
		}
		socket, e = syscall.Socket(syscall.AF_INET6, syscall.SOCK_DGRAM, 0)
		checks["udp_denied"] = e != nil
		if socket >= 0 {
			syscall.Close(socket)
		}
		e = exec.Command("/program", "-test.run=TestSandboxHelper").Run()
		checks["fork_denied"] = e != nil
		var limits syscall.Rlimit
		e = syscall.Getrlimit(syscall.RLIMIT_NOFILE, &limits)
		checks["limits_verified"] = e == nil && limits.Cur == 128 && limits.Max == 128
		e = syscall.Setrlimit(syscall.RLIMIT_NOFILE, &syscall.Rlimit{Cur: 129, Max: 129})
		checks["hard_limit_raise_denied"] = e != nil
		checks["pid_namespace"] = os.Getpid() == 1
		_, e = os.Stat("/proc")
		checks["proc_absent"] = os.IsNotExist(e)
		_, e = os.Stat("/sys")
		checks["sys_absent"] = os.IsNotExist(e)
		checks["mount_denied"] = unix.Mount("", "/", "tmpfs", 0, "") == unix.EPERM
		checks["unshare_denied"] = unix.Unshare(unix.CLONE_NEWUSER) == unix.EPERM
		_, e = unix.MemfdCreate("escape", 0)
		checks["memfd_denied"] = e == unix.EPERM
		b, _ := json.Marshal(checks)
		fmt.Println(string(b))
	case "threads":
		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				runtime.LockOSThread()
				defer runtime.UnlockOSThread()
				time.Sleep(50 * time.Millisecond)
			}()
		}
		wg.Wait()
		fmt.Println(`{"threads":true}`)
	case "unix":
		transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", "/run/workflow.sock")
		}}
		response, e := (&http.Client{Transport: transport, Timeout: time.Second}).Get("http://broker/test")
		if e != nil {
			panic(e)
		}
		defer response.Body.Close()
		io.Copy(os.Stdout, response.Body)
	case "cpu":
		for {
			runtime.KeepAlive(1)
		}
	case "memory", "memoryburst":
		b := make([]byte, 100<<20)
		for i := range b {
			b[i] = 1
		}
		if mode == "memory" {
			time.Sleep(time.Second)
		}
		runtime.KeepAlive(b)
		fmt.Println(`{"too_big":true}`)
	case "threadbudget":
		for i := 0; i < 256; i++ {
			go func() { runtime.LockOSThread(); time.Sleep(time.Minute) }()
		}
		time.Sleep(time.Minute)
	case "sleep":
		time.Sleep(time.Minute)
	case "output":
		fmt.Print(strings.Repeat("x", 2<<20))
	default:
		panic("unknown helper mode")
	}
	os.Exit(0)
}
func config(t *testing.T, mode string) Config {
	t.Helper()
	if os.Getenv("WORKFLOW_LINUX_SANDBOX_TEST") != "1" {
		t.Skip("explicit real Linux isolation test required")
	}
	if _, e := os.Stat("/usr/bin/bwrap"); e != nil {
		t.Fatal(e)
	}
	executable, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	// Race instrumentation needs the host toolchain's dynamic runtime. Keep the
	// untrusted child static while exercising the parent under the race detector.
	if helper := os.Getenv("WORKFLOW_LINUX_SANDBOX_HELPER"); helper != "" {
		executable = helper
	}
	return Config{CgroupRoot: os.Getenv("WORKFLOW_LINUX_CGROUP_ROOT"), Program: executable, Arguments: []string{"-test.run=^TestSandboxHelper$"}, Environment: []string{"WORKFLOW_TEST_CHILD=1", "WORKFLOW_TEST_MODE=" + mode}, CPUSeconds: 3, Wall: 5 * time.Second, MemoryMiB: 256}
}
func TestLinuxSandboxContainmentAndThreads(t *testing.T) {
	secret := t.TempDir() + "/private"
	if e := os.WriteFile(secret, []byte("private-data"), 0600); e != nil {
		t.Fatal(e)
	}
	cfg := config(t, "probe")
	cfg.Environment = append(cfg.Environment, "WORKFLOW_SECRET_PATH="+secret)
	r, e := Run(context.Background(), cfg)
	if e != nil {
		t.Fatal(e, r.Stderr, r)
	}
	var checks map[string]bool
	if json.Unmarshal(r.Output, &checks) != nil || len(checks) != 15 {
		t.Fatal(string(r.Output))
	}
	for k, v := range checks {
		if !v {
			t.Fatal(k, r)
		}
	}
	if !r.CgroupLimitsApplied || !r.LimitsApplied || !r.ChildExited || len(r.Namespaces) != 6 {
		t.Fatal(r)
	}
	r, e = Run(context.Background(), config(t, "threads"))
	if e != nil || !strings.Contains(string(r.Output), `"threads":true`) {
		t.Fatal(e, r.Stderr, r)
	}
}
func TestLinuxSandboxOnlyDeclaredUnixBroker(t *testing.T) {
	cfg := config(t, "unix")
	socket := t.TempDir() + "/broker.sock"
	listener, e := net.Listen("unix", socket)
	if e != nil {
		t.Fatal(e)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"broker":true}`) })}
	defer server.Close()
	go server.Serve(listener)
	// A healthy server exists, but no mount grants access until selected.
	r, e := Run(context.Background(), cfg)
	if e == nil || !r.LimitsApplied || !r.ChildExited || r.ChildPID < 2 {
		t.Fatal("undeclared broker denial was not verified", e, r)
	}
	cfg.BrokerSocket = socket
	r, e = Run(context.Background(), cfg)
	if e != nil || string(r.Output) != `{"broker":true}` {
		t.Fatal(e, r.Stderr, r)
	}
}
func TestLinuxSandboxResourceBudgetsAndCancellation(t *testing.T) {
	for _, mode := range []string{"cpu", "memory", "memoryburst", "threadbudget", "sleep", "output"} {
		t.Run(mode, func(t *testing.T) {
			cfg := config(t, mode)
			if mode == "cpu" {
				cfg.CPUSeconds = 1
			}
			if mode == "memory" || mode == "memoryburst" {
				cfg.MemoryMiB = 32
			}
			if mode == "sleep" {
				cfg.Wall = 250 * time.Millisecond
			}
			r, e := Run(context.Background(), cfg)
			if e == nil || len(r.Output) != 0 {
				t.Fatalf("failed program accepted: mode=%s error=%v output_bytes=%d", mode, e, len(r.Output))
			}
			if mode == "cpu" && !r.CPUExceeded {
				t.Fatal("CPU limit not accounted", e, r)
			}
			if (mode == "memory" || mode == "memoryburst") && !r.MemoryExceeded {
				t.Fatal("memory not accounted", e, r)
			}
			if !r.CgroupLimitsApplied || !r.LimitsApplied || !r.ChildExited || r.ChildPID < 2 {
				t.Fatal("program never reached sandbox", e, r)
			}
			if mode == "sleep" && e != context.DeadlineExceeded {
				t.Fatal("cancellation not reached", e, r)
			}
			if mode == "output" && !strings.Contains(e.Error(), "output limit") {
				t.Fatal("output limit not reached", e, r)
			}
			if mode == "threadbudget" && !r.PidsExceeded {
				t.Fatal("thread ceiling missing", e, r)
			}
			if r.MonitorError != "" {
				t.Fatal(r.MonitorError, r.Stderr)
			}
		})
	}
	r, e := Run(context.Background(), config(t, "threads"))
	if e != nil {
		t.Fatal("healthy follow-up failed", e, r.Stderr)
	}
}

func TestLinuxSandboxExplicitCancellation(t *testing.T) {
	cfg := config(t, "sleep")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	timer := time.AfterFunc(200*time.Millisecond, cancel)
	defer timer.Stop()
	r, err := Run(ctx, cfg)
	if err != context.Canceled || !r.LimitsApplied || !r.ChildExited || len(r.Output) != 0 {
		t.Fatalf("cancellation not verified: error=%v result=%+v", err, r)
	}
}

func TestLinuxSandboxRejectsInvalidSetup(t *testing.T) {
	for _, mode := range []string{"cpu", "memory", "wall", "environment", "argument", "script", "socket", "cgroup", "fake-cgroup"} {
		t.Run(mode, func(t *testing.T) {
			cfg := config(t, "threads")
			switch mode {
			case "cgroup":
				cfg.CgroupRoot = ""
			case "fake-cgroup":
				cfg.CgroupRoot = t.TempDir()
			case "cpu":
				cfg.CPUSeconds = 0
			case "memory":
				cfg.MemoryMiB = 0
			case "wall":
				cfg.Wall = 0
			case "environment":
				cfg.Environment = append(cfg.Environment, "LD_PRELOAD=/escape")
			case "argument":
				cfg.Arguments = append(cfg.Arguments, "nul\x00byte")
			case "script":
				cfg.Program = t.TempDir() + "/program"
				if err := os.WriteFile(cfg.Program, []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
					t.Fatal(err)
				}
			case "socket":
				cfg.BrokerSocket = cfg.Program
			}
			r, err := Run(context.Background(), cfg)
			if err == nil || r.ChildPID != 0 || len(r.Output) != 0 {
				t.Fatalf("invalid setup accepted: %v %+v", err, r)
			}
		})
	}
}
