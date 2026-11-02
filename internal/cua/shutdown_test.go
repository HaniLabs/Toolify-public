package cua

import (
	"context"
	"errors"
	"github.com/gorilla/websocket"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func closeFixture(t *testing.T, exited *atomic.Bool, exit bool) (string, func()) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		var command map[string]any
		if err = c.ReadJSON(&command); err != nil {
			return
		}
		if command["method"] != "Browser.close" || len(command) != 3 {
			t.Error("unexpected lifecycle authority", command)
		}
		if exit {
			exited.Store(true)
		}
		_ = c.WriteJSON(map[string]any{"id": 1, "result": map[string]any{}})
	}))
	return "ws" + strings.TrimPrefix(server.URL, "http"), server.Close
}
func TestGracefulCloseRequiresProcessExitNotSocketOrAck(t *testing.T) {
	for _, exit := range []bool{true, false} {
		t.Run(map[bool]string{true: "exit", false: "ack_only"}[exit], func(t *testing.T) {
			var exited atomic.Bool
			endpoint, cleanup := closeFixture(t, &exited, exit)
			defer cleanup()
			identity := func(int) (string, bool, error) { return "owned-start", !exited.Load(), nil }
			ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
			defer cancel()
			err := closeOwnedProfile(ctx, "owned-start", endpoint, 123, identity, func(context.Context, int) (string, error) { return endpoint, nil })
			if (err == nil) != exit {
				t.Fatal("ack/EOF confused with process exit", err)
			}
		})
	}
}
func TestGracefulCloseRefusesChangedOrUnprovedOwnership(t *testing.T) {
	for _, reason := range []string{"start", "gone", "lookup-error", "endpoint", "remote", "missing", "after-dial"} {
		t.Run(reason, func(t *testing.T) {
			var commands atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				c, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
				if err != nil {
					return
				}
				defer c.Close()
				var command any
				if c.ReadJSON(&command) == nil {
					commands.Add(1)
				}
			}))
			defer server.Close()
			endpoint := "ws" + strings.TrimPrefix(server.URL, "http")
			expected := "owned-start"
			calls := 0
			if reason == "remote" {
				endpoint = "ws://192.0.2.1:9222/devtools/page/id"
			}
			if reason == "missing" {
				expected = ""
			}
			identity := func(int) (string, bool, error) {
				calls++
				switch reason {
				case "start":
					return "different", true, nil
				case "gone":
					return "", false, nil
				case "lookup-error":
					return "", false, errors.New("unavailable")
				case "after-dial":
					if calls > 1 {
						return "reused", true, nil
					}
				}
				return "owned-start", true, nil
			}
			resolve := func(context.Context, int) (string, error) {
				if reason == "endpoint" {
					return endpoint + "changed", nil
				}
				return endpoint, nil
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if closeOwnedProfile(ctx, expected, endpoint, 123, identity, resolve) == nil {
				t.Fatal("unsafe close admitted")
			}
			if commands.Load() != 0 {
				t.Fatal("command reached unproved browser")
			}
		})
	}
}
func TestUnprovedBrowserFallbackIsExplicitWithoutExposingProfilePath(t *testing.T) {
	b := &Browser{}
	b.closeProfile()
	if b.Shutdown == nil || !b.Shutdown.Requested || !b.Shutdown.Fallback || b.Shutdown.GracefulExit || b.Shutdown.Reason == "" {
		t.Fatal(b.Shutdown)
	}
}
