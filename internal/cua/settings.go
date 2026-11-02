package cua

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/gorilla/websocket"
	"math"
	"regexp"
	"strings"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/language"
)

// BrowserSettings is environment configuration, never an arbitrary CDP command.
// Locale affects Intl formatting. Languages separately configures page language
// preferences and Accept-Language; neither changes OS or browser chrome language.
type BrowserSettings struct {
	Languages   []string          `json:"languages,omitempty"`
	Viewport    *ViewportSettings `json:"viewport,omitempty"`
	Window      *WindowSettings   `json:"window,omitempty"`
	Timezone    string            `json:"timezone,omitempty"`
	Locale      string            `json:"locale,omitempty"`
	ColorScheme string            `json:"color_scheme,omitempty"`
}

func (s *BrowserSettings) UnmarshalJSON(data []byte) error {
	type plain BrowserSettings
	var decoded plain
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&decoded); err != nil {
		return err
	}
	*s = BrowserSettings(decoded)
	return nil
}

type WindowSettings struct {
	Width  int `json:"width"`
	Height int `json:"height"`
}
type ViewportSettings struct {
	Width             int     `json:"width"`
	Height            int     `json:"height"`
	DeviceScaleFactor float64 `json:"device_scale_factor"`
}
type SettingsReceipt struct {
	Requested    BrowserSettings `json:"requested"`
	TargetID     string          `json:"target_id"`
	Applied      []string        `json:"applied"`
	WindowBounds map[string]any  `json:"window_bounds,omitempty"`
	Basis        string          `json:"basis"`
}

var localePattern = regexp.MustCompile(`^[A-Za-z]{2,3}(?:[-_][A-Za-z0-9]{2,8}){0,3}$`)

func (s *BrowserSettings) Validate() error {
	if s == nil {
		return nil
	}
	if err := language.Validate(s.Languages); err != nil {
		return err
	}
	if s.Languages == nil && s.Viewport == nil && s.Window == nil && s.Timezone == "" && s.Locale == "" && s.ColorScheme == "" {
		return errors.New("browser_settings must specify at least one setting")
	}
	if v := s.Viewport; v != nil {
		if v.Width < 320 || v.Width > 3840 || v.Height < 240 || v.Height > 2160 || math.IsNaN(v.DeviceScaleFactor) || math.IsInf(v.DeviceScaleFactor, 0) || v.DeviceScaleFactor < 1 || v.DeviceScaleFactor > 3 || float64(v.Width*v.Height)*v.DeviceScaleFactor*v.DeviceScaleFactor > 16777216 {
			return errors.New("viewport requires 320..3840 by 240..2160 CSS pixels, scale 1..3 and at most 16 megapixels")
		}
	}
	if w := s.Window; w != nil && (w.Width < 400 || w.Width > 3840 || w.Height < 400 || w.Height > 2160) {
		return errors.New("window requires 400..3840 by 400..2160 pixels")
	}
	if s.Timezone != "" {
		if s.Timezone == "Local" || len(s.Timezone) > 100 {
			return errors.New("explicit IANA timezone required")
		}
		if _, err := time.LoadLocation(s.Timezone); err != nil {
			return errors.New("unknown IANA timezone")
		}
	}
	if s.Locale != "" && !localePattern.MatchString(s.Locale) {
		return errors.New("locale must be a bounded ICU locale identifier")
	}
	if s.ColorScheme != "" && s.ColorScheme != "light" && s.ColorScheme != "dark" {
		return errors.New("color_scheme must be light or dark")
	}
	return nil
}

type settingsCall func(string, map[string]any) (json.RawMessage, error)

func applySettings(s *BrowserSettings, call settingsCall) (*SettingsReceipt, error) {
	r := &SettingsReceipt{Requested: *s, Basis: "CDP command acknowledgements on the owned page; window bounds read back; page-visible behavior requires outcome evidence"}
	raw, err := call("Target.getTargetInfo", map[string]any{})
	if err != nil {
		return nil, err
	}
	var info struct {
		Target struct {
			ID   string `json:"targetId"`
			Type string `json:"type"`
		} `json:"targetInfo"`
	}
	if json.Unmarshal(raw, &info) != nil || info.Target.Type != "page" || info.Target.ID == "" {
		return nil, errors.New("settings require an attested page target")
	}
	r.TargetID = info.Target.ID
	apply := func(method string, params map[string]any) error {
		if _, err := call(method, params); err != nil {
			return err
		}
		r.Applied = append(r.Applied, method)
		return nil
	}
	if w := s.Window; w != nil {
		raw, err = call("Browser.getWindowForTarget", map[string]any{"targetId": r.TargetID})
		if err != nil {
			return nil, err
		}
		var win struct {
			ID int `json:"windowId"`
		}
		if json.Unmarshal(raw, &win) != nil || win.ID == 0 {
			return nil, errors.New("owned page window unavailable")
		}
		if err = apply("Browser.setWindowBounds", map[string]any{"windowId": win.ID, "bounds": map[string]any{"windowState": "normal"}}); err != nil {
			return nil, err
		}
		if err = apply("Browser.setWindowBounds", map[string]any{"windowId": win.ID, "bounds": map[string]any{"width": w.Width, "height": w.Height}}); err != nil {
			return nil, err
		}
		// Window changes can settle asynchronously; require exact bounded readback.
		matched := false
		var actual map[string]any
		for i := 0; i < 20; i++ {
			raw, err = call("Browser.getWindowBounds", map[string]any{"windowId": win.ID})
			if err != nil {
				return nil, err
			}
			var result struct {
				Bounds map[string]any `json:"bounds"`
			}
			if json.Unmarshal(raw, &result) != nil {
				return nil, errors.New("invalid window bounds")
			}
			actual = result.Bounds
			if result.Bounds["width"] == float64(w.Width) && result.Bounds["height"] == float64(w.Height) {
				r.WindowBounds = result.Bounds
				matched = true
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if !matched {
			return nil, fmt.Errorf("requested window %dx%d was not applied (observed %v x %v); host may constrain window size", w.Width, w.Height, actual["width"], actual["height"])
		}
	}
	if v := s.Viewport; v != nil {
		if err = apply("Emulation.setDeviceMetricsOverride", map[string]any{"width": v.Width, "height": v.Height, "deviceScaleFactor": v.DeviceScaleFactor, "mobile": false}); err != nil {
			return nil, err
		}
	}
	if s.Timezone != "" {
		if err = apply("Emulation.setTimezoneOverride", map[string]any{"timezoneId": s.Timezone}); err != nil {
			return nil, err
		}
	}
	if s.Locale != "" {
		if err = apply("Emulation.setLocaleOverride", map[string]any{"locale": s.Locale}); err != nil {
			return nil, err
		}
	}
	if len(s.Languages) > 0 {
		if err = apply("Emulation.setUserAgentOverride", map[string]any{"userAgent": "", "acceptLanguage": strings.Join(s.Languages, ",")}); err != nil {
			return nil, err
		}
	}
	if s.ColorScheme != "" {
		if err = apply("Emulation.setEmulatedMedia", map[string]any{"features": []any{map[string]any{"name": "prefers-color-scheme", "value": s.ColorScheme}}}); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// configureSettings retains its session because Chromium emulation overrides are
// session scoped. The connection is configuration only; Cua owns all interaction.
func (b *Browser) configureSettings(ctx context.Context, s *BrowserSettings) error {
	if s == nil {
		return nil
	}
	if err := s.Validate(); err != nil {
		return err
	}
	current, running, err := processIdentity(b.PID)
	if err != nil || !running || b.processIdentity == "" || current != b.processIdentity {
		return errors.New("owned browser identity unavailable for settings")
	}
	endpoint, err := ownedEndpoint(ctx, b.PID)
	if err != nil || endpoint != b.CDPEndpoint {
		return errors.New("owned browser endpoint changed before settings")
	}
	conn, _, err := websocket.DefaultDialer.DialContext(ctx, endpoint, nil)
	if err != nil {
		return errors.New("browser settings connection unavailable")
	}
	success := false
	defer func() {
		if !success {
			conn.Close()
		}
	}()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	current, running, err = processIdentity(b.PID)
	if err != nil || !running || current != b.processIdentity {
		return errors.New("browser identity changed before settings")
	}
	conn.SetReadLimit(1 << 20)
	id := 0
	call := func(method string, params map[string]any) (json.RawMessage, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		deadline := time.Now().Add(5 * time.Second)
		if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
			deadline = d
		}
		conn.SetWriteDeadline(deadline)
		conn.SetReadDeadline(deadline)
		id++
		if err := conn.WriteJSON(map[string]any{"id": id, "method": method, "params": params}); err != nil {
			return nil, fmt.Errorf("browser setting %s could not be sent", method)
		}
		for {
			var reply struct {
				ID     int             `json:"id"`
				Result json.RawMessage `json:"result"`
				Error  json.RawMessage `json:"error"`
			}
			if err := conn.ReadJSON(&reply); err != nil {
				return nil, fmt.Errorf("browser setting %s response unavailable", method)
			}
			if reply.ID != id {
				continue
			}
			if len(reply.Error) > 0 && string(reply.Error) != "null" {
				return nil, fmt.Errorf("browser rejected setting %s", method)
			}
			return reply.Result, nil
		}
	}
	receipt, err := applySettings(s, call)
	if err != nil {
		return err
	}
	conn.SetReadDeadline(time.Time{})
	conn.SetWriteDeadline(time.Time{})
	b.settingsConn = conn
	b.Settings = receipt
	b.settingsDone = make(chan struct{})
	go func() {
		defer close(b.settingsDone)
		for {
			if _, _, e := conn.ReadMessage(); e != nil {
				return
			}
		}
	}()
	success = true
	return nil
}

// SettingsDone closes if the session that holds the overrides is lost.
func (b *Browser) SettingsDone() <-chan struct{} { return b.settingsDone }
