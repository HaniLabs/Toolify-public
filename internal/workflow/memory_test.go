package workflow

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestMemoryAdmissionAndLegacySerialization(t *testing.T) {
	m := Manager{Root: t.TempDir()}
	s := Spec{Name: "memory", AccountID: "a", Mode: "http", ReadOnly: true, TimeoutSeconds: 5, Evidence: []string{"run/event"}, AllowedOrigins: []string{"http://127.0.0.1:7320"}, Source: "package main;func main(){}"}
	for _, value := range []int{-1, 1, 31, 1025} {
		s.MemoryMiB = value
		if _, err := m.Create(s); err == nil {
			t.Fatalf("accepted memory %d", value)
		}
	}
	for _, value := range []int{0, 32, 64, 1024} {
		s.MemoryMiB = value
		v, err := m.Create(s)
		if err != nil {
			t.Fatal(err)
		}
		loaded, err := m.Get(v.ID)
		if err != nil || loaded.Spec.MemoryMiB != value {
			t.Fatal(loaded, err)
		}
		budget, err := memoryBudget(loaded.Spec)
		if err != nil || value == 0 && budget != 256 || value != 0 && budget != value {
			t.Fatal(budget, err)
		}
	}
	// Added fields must not change the serialization of old sealed reports.
	old := `{"cpu_seconds":1,"wall_seconds":5,"open_files":128,"core_bytes":0,"limits_applied":true,"user_cpu_ms":1,"system_cpu_ms":2,"exit_code":0,"cpu_exceeded":false,"cpu_poll_ms":25}`
	var report Execution
	if err := json.Unmarshal([]byte(old), &report); err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(report)
	if err != nil || string(encoded) != old {
		t.Fatal("legacy execution seal changed", string(encoded), err)
	}
}

func TestRealResidentMemoryBudgets(t *testing.T) {
	goBin := os.Getenv("WORKFLOW_TEST_GO")
	if goBin == "" || runtime.GOOS != "darwin" {
		t.Skip("requires real macOS compiler and sandbox")
	}
	m := Manager{Root: t.TempDir(), Go: goBin}
	s := Spec{Name: "memory", AccountID: "a", Mode: "http", ReadOnly: true, TimeoutSeconds: 10, CPUSeconds: 3, MemoryMiB: 64, Evidence: []string{"run/event"}, AllowedOrigins: []string{"http://127.0.0.1:7320"}, Source: `package main
import("encoding/json";"os";"time")
func main(){var in struct{Mode string};json.NewDecoder(os.Stdin).Decode(&in)
var held [][]byte
if in.Mode=="slow" || in.Mode=="burst" {
 for n:=0;n<32;n++ {block:=make([]byte,4<<20);for i:=0;i<len(block);i+=4096 {block[i]=1};held=append(held,block);if in.Mode=="slow" {time.Sleep(5*time.Millisecond)}}
 if in.Mode=="slow" {time.Sleep(5*time.Second)}
} else {block:=make([]byte,16<<20);for i:=0;i<len(block);i+=4096{block[i]=1};held=append(held,block);time.Sleep(60*time.Millisecond)}
sum:=0;for _,block:=range held {sum+=int(block[0])};json.NewEncoder(os.Stdout).Encode(map[string]any{"ok":true,"blocks":sum})}`}
	v, err := m.Create(s)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.Build(context.Background(), v.ID); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"slow", "burst"} {
		start := time.Now()
		input, _ := json.Marshal(map[string]string{"mode": mode})
		r, err := m.Run(context.Background(), v.ID, input, true)
		if err == nil || !strings.Contains(err.Error(), "resident memory budget exceeded") || r.Execution == nil || !r.Execution.MemoryExceeded || r.Output != nil || time.Since(start) > 8*time.Second {
			t.Fatal(mode, r, err)
		}
		x := r.Execution
		t.Logf("%s memory rejection: %+v", mode, x)
		if x.MemoryMiB != 64 || x.MemoryPollMS != 25 || x.PeakResidentBytes < 64<<20 || x.PeakResidentBytes > 512<<20 || x.CPUExceeded || x.ContextError != "" {
			t.Fatal("unexpected accounting", x)
		}
		if mode == "slow" && (x.Signal != "killed" || x.SampledResidentBytes < 64<<20 || x.ResourceSamples < 1) {
			t.Fatal("sampling did not stop growing process", x)
		}
	}
	r, err := m.Run(context.Background(), v.ID, json.RawMessage(`{}`), true)
	t.Logf("healthy memory accounting: %+v", r.Execution)
	// A short-lived healthy allocation can fall between sampler observations,
	// especially on a shared CI host. Verify its byte units from wait4's final
	// high-water mark; the growing-process case above separately proves that
	// sampling detects an over-budget process and kills it.
	if err != nil || r.Execution == nil || r.Execution.MemoryExceeded || r.Execution.PeakResidentBytes < 16<<20 || r.Execution.PeakResidentBytes >= 64<<20 || !strings.Contains(string(r.Output), `"ok":true`) {
		t.Fatal("healthy allocation or resident byte units wrong", r.Execution, r, err)
	}
	// Verify final accounting independently of samples, using the known
	// allocation-only fixture that exits successfully after touching 128 MiB.
	dir, _ := m.dir(v.ID)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(dir, "program"))
	cmd.Stdin = strings.NewReader(`{"mode":"burst"}`)
	var out bytes.Buffer
	cmd.Stdout = &out
	if err = cmd.Run(); err != nil {
		t.Fatal(err)
	}
	final := Execution{CPUSeconds: 3, MemoryMiB: 64}
	final.recordProcessState(cmd.ProcessState)
	if !strings.Contains(out.String(), `"ok":true`) || final.ExitCode != 0 || !final.MemoryExceeded || final.ResourceSamples != 0 || final.PeakResidentBytes < 128<<20 || final.MonitorError != "" {
		t.Fatal("post-exit budget decision failed", final, out.String())
	}
	t.Logf("successful process exit rejected by final accounting: %+v", final)

}
