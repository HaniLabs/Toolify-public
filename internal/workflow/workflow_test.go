package workflow

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestSourceAndVersionAdmission(t *testing.T) {
	m := Manager{Root: t.TempDir()}
	base := Spec{Name: "lookup", AccountID: "a", Mode: "http", ReadOnly: true, TimeoutSeconds: 5, Evidence: []string{"run/event"}, AllowedOrigins: []string{"http://127.0.0.1:7320"}, Source: `package main
import "os/exec"
func main(){exec.Command("sh").Run()}`}
	if _, e := m.Create(base); e == nil {
		t.Fatal("subprocess import admitted")
	}
	base.Source = "package main\nfunc main(){}"
	v, e := m.Create(base)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = m.Run(context.Background(), v.ID, json.RawMessage(`{}`), false); e == nil {
		t.Fatal("unbuilt workflow admitted")
	}
	base.ReadOnly = false
	if _, e = m.Create(base); e == nil {
		t.Fatal("consequential workflow admitted")
	}
}
func TestRealSandboxAndValidation(t *testing.T) {
	goBin := os.Getenv("WORKFLOW_TEST_GO")
	if goBin == "" || runtime.GOOS != "darwin" {
		t.Skip("set WORKFLOW_TEST_GO on macOS for real compiler/sandbox integration")
	}
	m := Manager{Root: t.TempDir(), Go: goBin}
	s := Spec{Name: "echo", AccountID: "a", Mode: "http", ReadOnly: true, TimeoutSeconds: 2, Evidence: []string{"run/event"}, AllowedOrigins: []string{"http://127.0.0.1:7320"}, Source: `package main
import("encoding/json";"os")
func main(){var in map[string]any;json.NewDecoder(os.Stdin).Decode(&in);_,e:=os.ReadFile("/etc/passwd");in["file_denied"]=e!=nil;json.NewEncoder(os.Stdout).Encode(in)}`}
	v, e := m.Create(s)
	if e != nil {
		t.Fatal(e)
	}
	if v, e = m.Build(context.Background(), v.ID); e != nil {
		t.Fatal(e)
	}
	cases := []Validation{{Input: json.RawMessage(`{"q":"a"}`), Expected: json.RawMessage(`{"q":"a","file_denied":true}`)}, {Input: json.RawMessage(`{"q":"b"}`), Expected: json.RawMessage(`{"q":"b","file_denied":true}`)}}
	v, e = m.Validate(context.Background(), v.ID, cases)
	if e != nil || !v.Validated {
		t.Fatalf("validation: %+v %v", v.Validation, e)
	}
	if _, e = m.Run(context.Background(), v.ID, json.RawMessage(`{"q":"fresh"}`), false); e != nil {
		t.Fatal(e)
	}
	v, e = m.Build(context.Background(), v.ID)
	if e != nil || v.Validated || len(v.Validation) != 0 {
		t.Fatal("rebuilt candidate retained validation", v, e)
	}
	if _, e = m.Seal(v.ID); e == nil {
		t.Fatal("rebuilt candidate sealed without new validation")
	}
	if v, e = m.Validate(context.Background(), v.ID, cases); e != nil || !v.Validated {
		t.Fatal(e)
	}
	if v, e = m.Seal(v.ID); e != nil || v.SealedAt.IsZero() {
		t.Fatal("verified executable did not seal", e)
	}
	if _, e = m.Build(context.Background(), v.ID); e == nil {
		t.Fatal("sealed executable rebuilt")
	}
	if _, e = m.Validate(context.Background(), v.ID, cases); e == nil {
		t.Fatal("sealed validation rewritten")
	}
	if _, e = m.Run(context.Background(), v.ID, json.RawMessage(`{"q":"sealed"}`), false); e != nil {
		t.Fatal("sealed executable cannot run", e)
	}
	dir, _ := m.dir(v.ID)
	if e = os.WriteFile(filepath.Join(dir, "program"), []byte("tampered"), 0700); e != nil {
		t.Fatal(e)
	}
	if _, e = m.Run(context.Background(), v.ID, json.RawMessage(`{}`), false); e == nil {
		t.Fatal("tampered binary ran")
	}
	_ = time.Second
}
