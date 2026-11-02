package service

import (
	"bytes"
	"context"
	"encoding/base64"
	"image"
	"image/png"
	"testing"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/collector"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/cua"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

func TestProtectedScreenshotPermissionsAndArtifactCategories(t *testing.T) {
	s, _ := accountFixture(t)
	var pixels bytes.Buffer
	png.Encode(&pixels, image.NewRGBA(image.Rect(0, 0, 2, 3)))
	capture := &Capture{Scope: collector.Scope{RunID: "screen", AccountID: "a", EnvironmentID: "env-a"}}
	refs, err := s.saveImages(capture, "action", "before", []cua.Image{{MimeType: "image/png", Data: base64.StdEncoding.EncodeToString(pixels.Bytes())}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Call(context.Background(), "agent", "evidence.artifact", map[string]any{"account_id": "a", "event_ref": refs[0]}); err == nil {
		t.Fatal("default read scope disclosed pixels")
	}
	_, err = s.Call(context.Background(), "owner", "account.access", map[string]any{"account_id": "a", "principals": []string{"agent"}, "grants": map[string][]string{"agent": {"evidence.artifact"}}})
	if err != nil {
		t.Fatal(err)
	}
	result, err := s.Call(context.Background(), "agent", "evidence.artifact", map[string]any{"account_id": "a", "event_ref": refs[0]})
	if err != nil {
		t.Fatal(err)
	}
	decoded, _ := base64.StdEncoding.DecodeString(result.(map[string]any)["data"].(string))
	if !bytes.Equal(decoded, pixels.Bytes()) {
		t.Fatal("pixels changed")
	}
	if _, err = s.Call(context.Background(), "owner", "evidence.artifact", map[string]any{"account_id": "b", "event_ref": refs[0]}); err == nil {
		t.Fatal("cross-account artifact disclosure")
	}
	secret, err := s.Evidence.Append(evidence.Event{RunID: "auth", AccountID: "a", EnvironmentID: "env-a", Kind: "auth.handoff"}, []byte("cookie=secret"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Call(context.Background(), "agent", "evidence.artifact", map[string]any{"account_id": "a", "event_ref": secret.RunID + "/" + secret.ID}); err == nil {
		t.Fatal("image/source grant disclosed session material")
	}
	if _, err = s.Call(context.Background(), "owner", "account.disconnect", map[string]any{"account_id": "a"}); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Call(context.Background(), "owner", "evidence.artifact", map[string]any{"account_id": "a", "event_ref": refs[0]}); err != nil {
		t.Fatal("owner cannot inspect retained image after disconnect", err)
	}
	if _, err = s.saveImages(capture, "action", "before", []cua.Image{{MimeType: "image/png", Data: base64.StdEncoding.EncodeToString([]byte("not PNG"))}}); err == nil {
		t.Fatal("invalid image accepted")
	}
}
func TestCaptureRefusesCallerSuppliedBrowserBinding(t *testing.T) {
	s, _ := accountFixture(t)
	s.captures["run"] = &Capture{Scope: collector.Scope{RunID: "run", AccountID: "a", EnvironmentID: "env-a"}}
	defer delete(s.captures, "run")
	for _, key := range []string{"pid", "window_id", "session", "target_id", "tab_id"} {
		_, err := s.Call(context.Background(), "owner", "capture.action", map[string]any{"account_id": "a", "run_id": "run", "tool": "get_browser_state", "arguments": map[string]any{key: "foreign-binding"}})
		if err == nil {
			t.Fatal("binding override accepted", key)
		}
	}
}

func TestPerfettoArtifactsRequireGrantAndPreserveBinary(t *testing.T) {
	s, _ := accountFixture(t)
	for _, kind := range []string{"android.perfetto.chunk", "android.perfetto.report"} {
		raw := []byte{0, 1, 255, 128, 10}
		if kind == "android.perfetto.report" {
			raw = []byte(`{"slices":[{"name":"private"}]}`)
		}
		ev, e := s.Evidence.Append(evidence.Event{RunID: "trace", AccountID: "a", EnvironmentID: "env-a", Kind: kind}, raw)
		if e != nil {
			t.Fatal(e)
		}
		args := map[string]any{"account_id": "a", "event_ref": "trace/" + ev.ID}
		if _, e = s.Call(context.Background(), "agent", "evidence.artifact", args); e == nil {
			t.Fatal("ungranted artifact access")
		}
		out, e := s.Call(context.Background(), "owner", "evidence.artifact", args)
		if e != nil {
			t.Fatal(e)
		}
		data := out.(map[string]any)
		var got []byte
		if kind == "android.perfetto.chunk" {
			got, e = base64.StdEncoding.DecodeString(data["data"].(string))
			if data["mime_type"] != "application/octet-stream" {
				t.Fatal(data)
			}
		} else {
			got = []byte(data["text"].(string))
		}
		if e != nil || !bytes.Equal(raw, got) {
			t.Fatal("artifact altered", e)
		}
		args["account_id"] = "b"
		if _, e = s.Call(context.Background(), "owner", "evidence.artifact", args); e == nil {
			t.Fatal("cross-account artifact")
		}
	}
}

func TestWebsocketFrameArtifactGrantExcludesHandshakes(t *testing.T) {
	s, _ := accountFixture(t)
	frameRef := ""
	for _, kind := range []string{"Network.webSocketFrameSent", "Network.webSocketFrameReceived", "Network.eventSourceMessageReceived", "EventSource.requestObserved", "EventSource.responseObserved", "Network.webSocketWillSendHandshakeRequest", "Network.webSocketHandshakeResponseReceived"} {
		raw := []byte(`{"params":{"response":{"payloadData":"private-payload"}}}`)
		ev, err := s.Evidence.Append(evidence.Event{RunID: "sockets", AccountID: "a", EnvironmentID: "env-a", Kind: kind}, raw)
		if err != nil {
			t.Fatal(err)
		}
		args := map[string]any{"account_id": "a", "event_ref": "sockets/" + ev.ID}
		if _, err = s.Call(context.Background(), "agent", "evidence.artifact", args); err == nil {
			t.Fatal("default grant disclosed frame")
		}
		out, err := s.Call(context.Background(), "owner", "evidence.artifact", args)
		if kind == "Network.webSocketFrameSent" || kind == "Network.webSocketFrameReceived" || kind == "Network.eventSourceMessageReceived" {
			frameRef = "sockets/" + ev.ID
			if err != nil {
				t.Fatal(err)
			}
			result := out.(map[string]any)
			if result["mime_type"] != "application/json" || result["text"] != string(raw) {
				t.Fatal(result)
			}
		} else if err == nil {
			t.Fatal("handshake artifact exposed")
		}
		args["account_id"] = "b"
		if _, err = s.Call(context.Background(), "owner", "evidence.artifact", args); err == nil {
			t.Fatal("foreign account artifact disclosed")
		}
	}
	_, err := s.Call(context.Background(), "owner", "account.access", map[string]any{"account_id": "a", "principals": []string{"agent"}, "grants": map[string][]string{"agent": {"evidence.artifact"}}})
	if err != nil {
		t.Fatal(err)
	}
	args := map[string]any{"account_id": "a", "event_ref": frameRef}
	if _, err = s.Call(context.Background(), "agent", "evidence.artifact", args); err != nil {
		t.Fatal("explicit frame grant refused", err)
	}
	if _, err = s.Call(context.Background(), "owner", "account.revoke", map[string]any{"account_id": "a", "principal": "agent"}); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Call(context.Background(), "agent", "evidence.artifact", args); err == nil {
		t.Fatal("revoked frame grant still usable")
	}
}

func TestDBusArtifactsRequireExplicitGrantAndAccountScope(t *testing.T) {
	s, _ := accountFixture(t)
	raw := []byte(`{"payload":{"data":["private-query"]}}`)
	ev, err := s.Evidence.Append(evidence.Event{RunID: "dbus", AccountID: "a", EnvironmentID: "env-a", Kind: "linux.dbus.message"}, raw)
	if err != nil {
		t.Fatal(err)
	}
	args := map[string]any{"account_id": "a", "event_ref": "dbus/" + ev.ID}
	if _, err = s.Call(context.Background(), "agent", "evidence.artifact", args); err == nil {
		t.Fatal("default access disclosed IPC payload")
	}
	result, err := s.Call(context.Background(), "owner", "evidence.artifact", args)
	if err != nil {
		t.Fatal(err)
	}
	artifact := result.(map[string]any)
	if artifact["mime_type"] != "application/json" || artifact["text"] != string(raw) {
		t.Fatal(artifact)
	}
	args["account_id"] = "b"
	if _, err = s.Call(context.Background(), "owner", "evidence.artifact", args); err == nil {
		t.Fatal("cross-account IPC artifact")
	}
}

func TestMacLogArtifactsRequireExplicitGrantAndAccountScope(t *testing.T) {
	s, _ := accountFixture(t)
	raw := []byte(`{"payload":{"data":["private-query"]}}`)
	ev, err := s.Evidence.Append(evidence.Event{RunID: "dbus", AccountID: "a", EnvironmentID: "env-a", Kind: "macos.unified.log"}, raw)
	if err != nil {
		t.Fatal(err)
	}
	args := map[string]any{"account_id": "a", "event_ref": "dbus/" + ev.ID}
	if _, err = s.Call(context.Background(), "agent", "evidence.artifact", args); err == nil {
		t.Fatal("default access disclosed OSLog payload")
	}
	result, err := s.Call(context.Background(), "owner", "evidence.artifact", args)
	if err != nil {
		t.Fatal(err)
	}
	artifact := result.(map[string]any)
	if artifact["mime_type"] != "application/json" || artifact["text"] != string(raw) {
		t.Fatal(artifact)
	}
	args["account_id"] = "b"
	if _, err = s.Call(context.Background(), "owner", "evidence.artifact", args); err == nil {
		t.Fatal("cross-account OSLog artifact")
	}
}
