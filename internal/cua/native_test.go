package cua

import (
	"bytes"
	"encoding/base64"
	"image"
	"image/png"
	"testing"
)

func nativeTestSnapshot() (NativeBinding, NativeSnapshot, []Image) {
	b := NativeBinding{PID: 42, WindowID: 10, WindowTitle: "Catalog", BundleID: "org.example.Catalog"}
	yes := true
	parent := 0
	root := NativeNode{Index: 0, Token: "s00000001:0", Role: "AXWindow", Label: "Catalog"}
	field := NativeNode{Index: 1, Token: "s00000001:1", Parent: &parent, Role: "AXTextField", Label: "Query", Enabled: &yes, Actions: []string{"AXPress"}}
	field.Frame.X = 1
	field.Frame.Y = 1
	field.Frame.W = 8
	field.Frame.H = 8
	menu := NativeNode{Index: 2, Token: "s00000001:2", Role: "AXMenuBar", Label: "unrelated"}
	s := NativeSnapshot{ID: "s00000001", PID: 42, WindowID: 10, WindowTitle: "Catalog", Nodes: []NativeNode{root, field, menu}, ScreenshotValid: true, ScreenshotWidth: 10, ScreenshotHeight: 10, CaptureID: "capture"}
	s.WindowBounds.Width = 10
	s.WindowBounds.Height = 10
	var out bytes.Buffer
	png.Encode(&out, image.NewRGBA(image.Rect(0, 0, 10, 10)))
	return b, s, []Image{{Data: base64.StdEncoding.EncodeToString(out.Bytes()), MimeType: "image/png"}}
}
func TestNativeWindowTreeRejectsForeignScopeAndInvalidPixels(t *testing.T) {
	b, s, i := nativeTestSnapshot()
	got, err := filterNativeSnapshot(b, s, i)
	if err != nil || len(got.Nodes) != 2 {
		t.Fatal(got, err)
	}
	if _, err = nativeActionNode(got, s.ID, "s00000001:2", "press", ""); err == nil {
		t.Fatal("menu bar admitted")
	}
	for _, mutate := range []func(*NativeSnapshot){func(s *NativeSnapshot) { s.PID++ }, func(s *NativeSnapshot) { s.WindowID++ }, func(s *NativeSnapshot) { s.ScreenshotValid = false }, func(s *NativeSnapshot) { s.Nodes[1].Token = "s00000002:1" }, func(s *NativeSnapshot) { s.Nodes = append(s.Nodes, s.Nodes[0]) }} {
		_, s, _ = nativeTestSnapshot()
		mutate(&s)
		if _, err = filterNativeSnapshot(b, s, i); err == nil {
			t.Fatal("invalid scope admitted")
		}
	}
	_, s, _ = nativeTestSnapshot()
	i[0].Data = "invalid"
	if _, err = filterNativeSnapshot(b, s, i); err == nil {
		t.Fatal("invalid PNG admitted")
	}
}
func TestNativeActionFreshnessBoundsAndDeclaredTypes(t *testing.T) {
	b, s, i := nativeTestSnapshot()
	s, err := filterNativeSnapshot(b, s, i)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = nativeActionNode(s, s.ID, s.Nodes[1].Token, "set_value", "blue"); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][4]string{{"s00000002", s.Nodes[1].Token, "set_value", "x"}, {s.ID, "s00000001:99", "press", ""}, {s.ID, s.Nodes[1].Token, "shell", ""}, {s.ID, s.Nodes[1].Token, "set_value", "x\x00y"}} {
		if _, err = nativeActionNode(s, args[0], args[1], args[2], args[3]); err == nil {
			t.Fatal("invalid action admitted", args)
		}
	}
	s.Nodes[1].Frame.W = 100
	if _, err = nativeActionNode(s, s.ID, s.Nodes[1].Token, "press", ""); err == nil {
		t.Fatal("out-of-window element admitted")
	}
	s.Nodes[1].Frame.W = 8
	s.Nodes[1].Role = "AXStaticText"
	if _, err = nativeActionNode(s, s.ID, s.Nodes[1].Token, "set_value", "x"); err == nil {
		t.Fatal("uneditable type admitted")
	}
}
