package cua

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/gorilla/websocket"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

type Browser struct {
	authority                    context.Context
	settingsDone                 chan struct{}
	settingsConn                 *websocket.Conn
	Settings                     *SettingsReceipt
	processIdentity              string
	Shutdown                     *ProfileShutdown
	Client                       *Client
	Session                      string
	PID                          int
	WindowID                     int
	TargetID, TabID, CDPEndpoint string
	Binding                      map[string]any
}

type CleanupError struct{ Err error }

func (e *CleanupError) Error() string { return "Cua browser cleanup unverified: " + e.Err.Error() }
func (e *CleanupError) Unwrap() error { return e.Err }

func Prepare(ctx context.Context, binary, session, profile string) (*Browser, error) {
	return PrepareConfigured(ctx, binary, session, profile, nil)
}
func PrepareConfigured(ctx context.Context, binary, session, profile string, settings *BrowserSettings) (*Browser, error) {
	return PrepareTracked(ctx, binary, session, profile, settings, nil)
}
func PrepareTracked(ctx context.Context, binary, session, profile string, settings *BrowserSettings, record func(*BrowserOwnership) error) (result *Browser, err error) {
	if runtime.GOOS == "linux" {
		return nil, errors.New("Linux browser capture requires browser_runtime=spaces")
	}
	if err := settings.Validate(); err != nil {
		return nil, err
	}
	c, e := Start(ctx, binary)
	if e != nil {
		return nil, e
	}
	return prepareBrowser(ctx, c, session, profile, settings, record)
}

func prepareBrowser(ctx context.Context, c *Client, session, profile string, settings *BrowserSettings, record func(*BrowserOwnership) error) (result *Browser, err error) {
	b := &Browser{Client: c, Session: session, authority: ctx}
	call := func(name string, args map[string]any) (map[string]any, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return c.Call(name, args)
	}
	ok := false
	defer func() {
		if !ok {
			if closeErr := b.Close(); closeErr != nil {
				err = errors.Join(err, &CleanupError{Err: closeErr})
			}
		}
	}()
	p := map[string]any{"mode": "isolated_new"}
	if profile != "" {
		p = map[string]any{"mode": "isolated_named", "name": profile}
	}
	r, e := call("browser_prepare", map[string]any{"session": session, "allow_launch": true, "profile": p})
	if e != nil {
		return nil, e
	}
	pid, _ := r["prepared_pid"].(float64)
	b.PID = int(pid)
	if b.PID == 0 {
		return nil, errors.New("Cua did not return prepared_pid")
	}
	b.processIdentity, _, _ = processIdentity(b.PID)
	if record != nil {
		controller := c.cmd.Process.Pid
		if c.ownerPID != 0 {
			controller = c.ownerPID
		}
		ownership, e := browserOwnership(ctx, b.PID, b.processIdentity, controller)
		if e != nil {
			return nil, e
		}
		if c.ownerPID != 0 {
			id, live, e := processIdentity(c.cmd.Process.Pid)
			if e != nil || !live {
				return nil, errors.New("Spaces MCP controller identity unavailable")
			}
			ownership.Controllers = append(ownership.Controllers, OwnedProcess{PID: c.cmd.Process.Pid, Identity: id})
		}
		if e = record(ownership); e != nil {
			return nil, e
		}
	}
	for attempt := 0; attempt < 15; attempt++ {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
		r, e = call("list_windows", map[string]any{"pid": b.PID})
		if e != nil {
			return nil, e
		}
		wins, _ := r["windows"].([]any)
		for _, raw := range wins {
			w, _ := raw.(map[string]any)
			bounds, _ := w["bounds"].(map[string]any)
			width, _ := bounds["width"].(float64)
			height, _ := bounds["height"].(float64)
			on, _ := w["is_on_screen"].(bool)
			if on && width > 300 && height > 300 {
				b.WindowID = int(w["window_id"].(float64))
				break
			}
		}
		if b.WindowID != 0 {
			break
		}
	}
	if b.WindowID == 0 {
		return nil, errors.New("Cua browser window unavailable; check platform permissions")
	}
	r, e = call("get_browser_state", map[string]any{"pid": b.PID, "window_id": b.WindowID, "session": session})
	if e != nil {
		return nil, e
	}
	b.Binding = r
	b.TargetID, _ = r["target_id"].(string)
	tabs, _ := r["tabs"].([]any)
	for _, raw := range tabs {
		tab, _ := raw.(map[string]any)
		active, _ := tab["active"].(bool)
		if active || len(tabs) == 1 {
			b.TabID, _ = tab["tab_id"].(string)
			break
		}
	}
	if b.TargetID == "" || b.TabID == "" {
		return nil, fmt.Errorf("Cua binding missing exact target/tab: %v", r)
	}
	endpoint, e := ownedEndpoint(ctx, b.PID)
	if e != nil {
		return nil, e
	}
	b.CDPEndpoint = endpoint
	if e = b.configureSettings(ctx, settings); e != nil {
		return nil, e
	}
	if settings != nil {
		b.Binding, e = b.Call("get_browser_state", map[string]any{})
		if e != nil {
			return nil, e
		}
	}
	ok = true
	return b, nil
}

// ownedEndpoint only inspects the PID that Cua just attested and launched. It
// never scans or attaches the user's existing profiles. The Driver has no
// observer-endpoint export in its public result; this macOS adapter is explicit.
func ownedEndpoint(ctx context.Context, pid int) (string, error) {
	dir, e := ownedProfile(ctx, pid)
	if e != nil {
		return "", e
	}
	ports, e := os.ReadFile(filepath.Join(dir, "DevToolsActivePort"))
	if e != nil {
		return "", e
	}
	port := strings.Split(string(ports), "\n")[0]
	if _, e = strconv.ParseUint(port, 10, 16); e != nil {
		return "", e
	}
	req, _ := http.NewRequestWithContext(ctx, "GET", "http://127.0.0.1:"+port+"/json/list", nil)
	client := &http.Client{Timeout: 5 * time.Second}
	resp, e := client.Do(req)
	if e != nil {
		return "", e
	}
	defer resp.Body.Close()
	var targets []struct {
		Type string `json:"type"`
		URL  string `json:"url"`
		WS   string `json:"webSocketDebuggerUrl"`
	}
	if e = json.NewDecoder(resp.Body).Decode(&targets); e != nil {
		return "", e
	}
	var pages []string
	for _, t := range targets {
		if t.Type == "page" {
			pages = append(pages, t.WS)
		}
	}
	if len(pages) != 1 {
		return "", errors.New("observer requires exactly one page in newly owned browser")
	}
	return pages[0], nil
}
func ownedProfile(ctx context.Context, pid int) (string, error) {
	raw, e := processCommand(ctx, pid)
	if e != nil {
		return "", e
	}
	re := regexp.MustCompile(`--user-data-dir=(.+?) --`)
	m := re.FindStringSubmatch(string(raw))
	if len(m) != 2 || strings.Count(string(raw), "--user-data-dir=") != 1 {
		return "", errors.New("owned profile directory absent from launched PID")
	}
	dir := strings.Trim(m[1], `"`)
	if !filepath.IsAbs(dir) {
		return "", errors.New("invalid owned profile path")
	}
	return filepath.Clean(dir), nil
}
func (b *Browser) Call(name string, args map[string]any) (map[string]any, error) {
	data, _, err := b.CallMedia(name, args)
	return data, err
}
func (b *Browser) CallMedia(name string, args map[string]any) (map[string]any, []Image, error) {
	if b.authority != nil {
		if err := b.authority.Err(); err != nil {
			return nil, nil, err
		}
	}
	a := map[string]any{}
	for k, v := range args {
		if k == "pid" || k == "window_id" || k == "session" || k == "target_id" || k == "tab_id" {
			continue
		}
		a[k] = v
	}
	a["session"] = b.Session
	a["target_id"] = b.TargetID
	a["tab_id"] = b.TabID
	return b.Client.CallMedia(name, a)
}
func (b *Browser) Close() error {
	if b.Client != nil {
		b.closeProfile()
		if b.settingsConn != nil {
			b.settingsConn.Close()
		}
		_, endErr := b.Client.Call("end_session", map[string]any{"session": b.Session})
		return errors.Join(endErr, b.Client.Close())
	}
	return nil
}
