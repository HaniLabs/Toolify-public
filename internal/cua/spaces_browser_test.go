package cua

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSpacesPreparationRequiresDurableCheckpointBeforeRuntime(t *testing.T) {
	if _, err := PrepareSpacesTracked(context.Background(), SpacesBrowserConfig{}, "session", "", nil, nil); err == nil || !strings.Contains(err.Error(), "checkpoints") {
		t.Fatal(err)
	}
}
func TestSpacesConfigurationDoesNotCreateHomeOrFollowAmbientOverrides(t *testing.T) {
	t.Setenv("CUA_DAEMON", "http://wrong.invalid")
	t.Setenv("CUA_ENV_TOKEN", "hidden")
	t.Setenv("CUA_SPACES_CLI", "wrong")
	env := strings.Join(spacesEnvironment("/private/home", "/private/cua", "/private/profiles"), "\n")
	for _, bad := range []string{"wrong.invalid", "CUA_ENV_TOKEN=", "CUA_SPACES_CLI=wrong"} {
		if strings.Contains(env, bad) {
			t.Fatal("inherited provider override", bad)
		}
	}
	if !strings.Contains(env, "CUA_DRIVER_BROWSER_PROFILE_ROOT=/private/profiles") {
		t.Fatal(env)
	}
	root := t.TempDir()
	missing := filepath.Join(root, "missing")
	if _, err := privateSpacesPath(missing, true); err == nil {
		t.Fatal("missing directory accepted")
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatal("directory created")
	}
	if _, err := privateSpacesPath("relative", true); err == nil {
		t.Fatal("relative configuration accepted")
	}
	os.Chmod(root, 0755)
	if _, err := privateSpacesPath(root, true); err == nil {
		t.Fatal("shared directory accepted")
	}
}
func TestSpacesCheckpointPhasesRejectIncompleteOrForeignOwnership(t *testing.T) {
	o := SpacesBrowserOwnership{Phase: "runtime-started", Runtime: OwnedProcess{PID: 123, Identity: "123:4:5"}, Directory: "/private/test/runtime", ProfileRoot: "/private/test/profiles"}
	if !validSpacesCheckpoint(o) {
		t.Fatal(o)
	}
	for _, phase := range []string{"", "client-started", "dispatch-enabled", "browser-owned"} {
		bad := o
		bad.Phase = phase
		if validSpacesCheckpoint(bad) {
			t.Fatal("incomplete phase accepted", phase)
		}
	}
	o.Client = &OwnedProcess{PID: 456, Identity: "456:4:5"}
	o.Phase = "client-started"
	if !validSpacesCheckpoint(o) {
		t.Fatal(o)
	}
	o.Phase = "dispatch-enabled"
	o.Space = "direct:127.0.0.1:12345"
	if !validSpacesCheckpoint(o) {
		t.Fatal(o)
	}
	for _, space := range []string{"direct:localhost:12345", "direct:192.0.2.1:12345", "direct:127.0.0.1:0", "local:other"} {
		bad := o
		bad.Space = space
		if validSpacesCheckpoint(bad) {
			t.Fatal("foreign endpoint accepted", space)
		}
	}
	bad := o
	bad.Phase = "browser-owned"
	bad.Browser = &BrowserOwnership{PID: 789, Identity: "789:4:5", ProcessGroup: 789, ProfileDirectory: o.ProfileRoot + "/account", Controllers: []OwnedProcess{o.Runtime, *o.Client}}
	if !validSpacesCheckpoint(bad) {
		t.Fatal("valid browser checkpoint refused")
	}
	bad.Browser.Controllers = []OwnedProcess{{PID: 999, Identity: "999:4:5"}}
	if validSpacesCheckpoint(bad) {
		t.Fatal("unrelated browser controllers accepted")
	}
	bad = o
	bad.ProfileRoot = "/"
	if validSpacesCheckpoint(bad) {
		t.Fatal("broad profile root accepted")
	}
	if runtime.GOOS == "darwin" {
		if _, err := VerifySpacesBrowserCleanup(context.Background(), &bad); err == nil {
			t.Fatal("invalid recovery state cleared")
		}
	}
}
