package service

import (
	"context"
	"testing"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/collector"
)

func TestProcessEnvironmentScopeAndPersistence(t *testing.T) {
	root := t.TempDir()
	s, err := New(root, "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { s.Close() }()
	args := map[string]any{"id": "env", "kind": "browser", "origins": []string{"https://example.com"}, "host_processes": true}
	_, err = s.Call(context.Background(), "owner", "environment.put", args)
	if !collector.ProcessTreeAvailable() {
		if err == nil {
			t.Fatal("unsupported platform accepted")
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	native := macReadEnv()
	native.HostProcesses = true
	if err = validateEnvironment(native); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Call(context.Background(), "owner", "environment.put", map[string]any{"id": "native", "kind": native.Kind, "macos": native.MacOS, "host_processes": true}); err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = New(root, "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	if !s.state.Environments["env"].HostProcesses {
		t.Fatal("collector opt-in lost across restart")
	}
	if !s.state.Environments["native"].HostProcesses {
		t.Fatal("native collector opt-in lost")
	}
	if _, err = s.Call(context.Background(), "agent", "environment.put", args); err == nil {
		t.Fatal("agent configured collector")
	}
	if err = validateEnvironment(Environment{ID: "android", Kind: "android-emulator", HostProcesses: true}); err == nil {
		t.Fatal("browser collector accepted for Android")
	}
}
