package service

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"image/png"
	"strconv"
	"strings"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/cua"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

// Pixel data and source code are separate protected artifacts. Ordinary queries
// expose only their metadata; artifact retrieval requires its own explicit grant.
func (s *Service) saveImages(c *Capture, action, phase string, images []cua.Image) ([]string, error) {
	basis := "Cua exact-tab observation returned for this action"
	if c.MacOS != nil {
		basis = "Cua exact native window observation; sequential with accessibility tree"
	} else if c.Desktop != nil {
		basis = "Cua full-Space screenshot; sequential with bound-window UI; pixels may include other applications"
	} else if c.Android != nil {
		basis = "Cua owned-device observation returned for this action; sequential UI/PNG"
	}
	imageProcess := c.Scope.ProcessID
	targetID, sessionID, targetType := "", "", ""
	if c.MacOS != nil {
		targetID = strconv.Itoa(c.MacOS.Binding.WindowID)
		sessionID = c.MacOS.Ownership.Session
		targetType = "macos-window"
	}
	if c.Desktop != nil {
		imageProcess = 0
		targetID = c.Desktop.Binding.Space
		sessionID = c.Desktop.Binding.BootID
		targetType = "linux-space"
	}
	refs := []string{}
	if len(images) > 4 {
		return nil, errors.New("too many Cua images")
	}
	for _, img := range images {
		if img.MimeType != "image/png" || len(img.Data) > base64.StdEncoding.EncodedLen(4<<20) {
			return nil, errors.New("Cua image must be PNG within 4 MiB")
		}
		raw, err := base64.StdEncoding.DecodeString(img.Data)
		if err != nil {
			return nil, err
		}
		cfg, err := png.DecodeConfig(bytes.NewReader(raw))
		if err != nil || cfg.Width < 1 || cfg.Height < 1 || int64(cfg.Width)*int64(cfg.Height) > 20000000 {
			return nil, errors.New("invalid or oversized Cua PNG dimensions")
		}
		hash := sha256.Sum256(raw)
		v, err := s.Evidence.Append(evidence.Event{RunID: c.Scope.RunID, AccountID: c.Scope.AccountID, EnvironmentID: c.Scope.EnvironmentID, ProcessID: imageProcess, TargetID: targetID, SessionID: sessionID, TargetType: targetType, Kind: "ui.screenshot", Links: []evidence.Link{{ActionID: action, Basis: basis, Status: "observed"}}, Data: map[string]any{"phase": phase, "mime_type": "image/png", "width": cfg.Width, "height": cfg.Height, "bytes": len(raw), "sha256": hex.EncodeToString(hash[:]), "redaction": "pixels are unredacted; explicit evidence.artifact permission required"}}, raw)
		if err != nil {
			return nil, err
		}
		refs = append(refs, v.RunID+"/"+v.ID)
	}
	return refs, nil
}

// Cua images are consumed from MCP image blocks, never duplicated in searchable
// metadata if a runtime also supplies a structured image representation.
func withoutImages(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, value := range x {
			if k == "images" || k == "image_data" || k == "screenshot_data" {
				continue
			}
			out[k] = withoutImages(value)
		}
		if mime, _ := x["mimeType"].(string); strings.HasPrefix(mime, "image/") {
			delete(out, "data")
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, value := range x {
			out[i] = withoutImages(value)
		}
		return out
	case string:
		if strings.HasPrefix(x, "data:image/") {
			return "[protected image]"
		}
	}
	return v
}
func (s *Service) artifact(account string, args map[string]any) (any, error) {
	run, id, ok := strings.Cut(stringArg(args, "event_ref"), "/")
	if !ok {
		return nil, errors.New("event_ref requires run/event")
	}
	event, found := s.findEvent(account, run, id)
	if !found || event.Artifact == "" {
		return nil, errors.New("artifact unavailable in account scope")
	}
	mime := ""
	switch event.Kind {
	case "ui.screenshot":
		mime = "image/png"
	case "android.ui":
		mime = "application/xml"
	case "android.perfetto.chunk":
		mime = "application/octet-stream"
	case "macos.appleevent.intent", "macos.appleevent.operation", "macos.unified.log", "macos.unified.signpost", "macos.unified.activity", "linux.dbus.operation", "linux.dbus.message", "desktop.ui", "android.input", "android.battery", "android.perfetto.report":
		mime = "application/json"
	case "Network.webSocketFrameSent", "Network.webSocketFrameReceived", "Network.eventSourceMessageReceived":
		// Explicit artifact grants include message payloads, never HTTP/WS
		// handshake headers or authentication-handoff artifacts.
		mime = "application/json"
	case "android.logcat", "android.stream.log":
		mime = "text/plain"
	case "Debugger.source":
		mime = "text/javascript"
	case "Page.resource":
		mime = stringArg(event.Data, "mime_type")
	default:
		return nil, errors.New("this artifact category cannot be retrieved through agent tools")
	}
	raw, err := s.Evidence.Raw(account, run, event.Artifact)
	if err != nil {
		return nil, err
	}
	result := map[string]any{"event_ref": run + "/" + id, "mime_type": mime, "bytes": len(raw), "sha256": event.Data["sha256"], "sensitivity": "explicitly authorized unredacted artifact"}
	if mime == "image/png" || mime == "application/octet-stream" {
		result["data"] = base64.StdEncoding.EncodeToString(raw)
	} else {
		result["text"] = string(raw)
	}
	return result, nil
}
