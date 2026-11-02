package cua

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"image/png"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/gofrs/flock"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/storage"
)

// NativeTarget is trusted host configuration. It never launches or quits an app.
type NativeTarget struct {
	BundleID    string `json:"bundle_id"`
	WindowTitle string `json:"window_title"`
}
type NativeBinding struct {
	BundleID        string `json:"bundle_id"`
	WindowTitle     string `json:"window_title"`
	PID             int    `json:"pid"`
	WindowID        int    `json:"window_id"`
	ProcessIdentity string `json:"process_identity"`
	DriverVersion   string `json:"driver_version"`
}
type NativeOwnership struct {
	Client       OwnedProcess `json:"client"`
	Daemon       OwnedProcess `json:"daemon"`
	ProcessGroup int          `json:"process_group"`
	Session      string       `json:"session"`
	Socket       string       `json:"socket"`
}
type NativeNode struct {
	Token   string   `json:"element_token"`
	Index   int      `json:"element_index"`
	Parent  *int     `json:"parent_index,omitempty"`
	Role    string   `json:"role"`
	Label   string   `json:"label,omitempty"`
	Value   any      `json:"value,omitempty"`
	Enabled *bool    `json:"enabled,omitempty"`
	Actions []string `json:"actions,omitempty"`
	Frame   struct {
		X float64 `json:"x"`
		Y float64 `json:"y"`
		W float64 `json:"w"`
		H float64 `json:"h"`
	} `json:"frame"`
}
type NativeSnapshot struct {
	ID               string                                `json:"snapshot_id"`
	PID              int                                   `json:"pid"`
	WindowID         int                                   `json:"window_id"`
	WindowTitle      string                                `json:"window_title"`
	Nodes            []NativeNode                          `json:"elements"`
	Truncated        bool                                  `json:"truncated"`
	Complete         bool                                  `json:"elements_complete"`
	ScreenshotValid  bool                                  `json:"screenshot_frame_valid"`
	ScreenshotWidth  int                                   `json:"screenshot_width"`
	ScreenshotHeight int                                   `json:"screenshot_height"`
	CaptureID        string                                `json:"capture_id"`
	WindowBounds     struct{ X, Y, Width, Height float64 } `json:"window_bounds"`
}
type NativeCleanupError struct{ Err error }

func (e *NativeCleanupError) Error() string {
	return "native Cua session cleanup unverified: " + e.Err.Error()
}
func (e *NativeCleanupError) Unwrap() error { return e.Err }

type Native struct {
	Binding      NativeBinding
	Ownership    NativeOwnership
	client       *Client
	cancel       context.CancelFunc
	lease        *flock.Flock
	mu           sync.Mutex
	last         NativeSnapshot
	once         sync.Once
	closeErr     error
	uncertain    error
	sessionReady bool
	fence        string
	marked       bool
	checkpoint   func(NativeCheckpoint) error
}

var nativeBundle = regexp.MustCompile(`^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)+$`)
var nativeSession = regexp.MustCompile(`^workflow-native-[a-f0-9]{16,64}$`)
var nativeSnapshotID = regexp.MustCompile(`^s[0-9a-f]{8}$`)

func (t NativeTarget) Validate() error {
	if len(t.BundleID) > 255 || !nativeBundle.MatchString(t.BundleID) || strings.TrimSpace(t.WindowTitle) == "" || len(t.WindowTitle) > 256 || strings.ContainsAny(t.WindowTitle, "\x00\r\n") {
		return errors.New("native target requires exact bundle ID and window title")
	}
	return nil
}

// StartNative attaches only to an existing CuaDriver daemon and pre-existing app.
// The lease is per OS user/desktop, shared across coordinator state directories.
// record must durably checkpoint the private proxy before any session tool call.
func StartNative(ctx context.Context, binary, socket, session string, target NativeTarget, record func(NativeOwnership) error) (n *Native, err error) {
	cache, e := os.UserCacheDir()
	if e != nil {
		return nil, e
	}
	return startNativeIn(ctx, binary, socket, session, target, record, filepath.Join(cache, "workflow-program"))
}

// StartNativeTracked durably records dispatch admission and successful session
// closure as well as ownership. record must be atomic and preserve its latest
// committed checkpoint on error; these records are trusted recovery evidence.
func StartNativeTracked(ctx context.Context, binary, socket, session string, target NativeTarget, record func(NativeCheckpoint) error) (*Native, error) {
	cache, err := os.UserCacheDir()
	if err != nil {
		return nil, err
	}
	if record == nil {
		return nil, errors.New("native lifecycle checkpoint required")
	}
	return startNativeWithCheckpointIn(ctx, binary, socket, session, target, func(o NativeOwnership) error {
		return record(NativeCheckpoint{Version: 1, Ownership: o, Phase: "prepared", UpdatedAt: time.Now().UTC(), NoToolsDispatched: true})
	}, record, filepath.Join(cache, "workflow-program"))
}

func startNativeIn(ctx context.Context, binary, socket, session string, target NativeTarget, record func(NativeOwnership) error, dir string) (n *Native, err error) {
	return startNativeWithCheckpointIn(ctx, binary, socket, session, target, record, nil, dir)
}
func startNativeWithCheckpointIn(ctx context.Context, binary, socket, session string, target NativeTarget, record func(NativeOwnership) error, checkpoint func(NativeCheckpoint) error, dir string) (n *Native, err error) {
	if runtime.GOOS != "darwin" || record == nil || !nativeSession.MatchString(session) {
		return nil, errors.New("native desktop requires macOS, durable ownership and a private session label")
	}
	if err = target.Validate(); err != nil {
		return nil, err
	}
	socket, err = filepath.EvalSymlinks(socket)
	if err != nil || !filepath.IsAbs(socket) {
		return nil, errors.New("existing absolute CuaDriver socket required")
	}
	st, e := os.Stat(socket)
	if e != nil || st.Mode()&os.ModeSocket == 0 {
		return nil, errors.New("CuaDriver endpoint must be an existing local socket")
	}
	if err = os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	lease := flock.New(filepath.Join(dir, "native-desktop.lock"))
	ok, e := lease.TryLock()
	if e != nil || !ok {
		lease.Close()
		return nil, errors.New("native desktop already leased")
	}
	fence := filepath.Join(dir, "native-desktop.pending.json")
	if _, e := os.Lstat(fence); !os.IsNotExist(e) {
		lease.Unlock()
		lease.Close()
		return nil, errors.New("native desktop cleanup pending; prior daemon session requires owner recovery")
	}
	lifetime, cancel := context.WithCancel(context.Background())
	n = &Native{checkpoint: checkpoint, fence: fence, lease: lease, cancel: cancel, Ownership: NativeOwnership{Session: session, Socket: socket}, Binding: NativeBinding{BundleID: target.BundleID, WindowTitle: target.WindowTitle, DriverVersion: "0.37.0"}}
	defer func() {
		if err != nil {
			err = errors.Join(err, n.Close())
			n = nil
		}
	}()
	// Startup has its own deadline; it is detached only after initialization.
	startup, stop := context.WithTimeout(ctx, 15*time.Second)
	defer stop()
	n.Ownership.Daemon, err = nativeSocketPeer(startup, socket)
	if err != nil {
		return n, err
	}
	abort := context.AfterFunc(startup, cancel)
	n.client, err = startClient(lifetime, binary, true, "mcp", "--socket", socket)
	abort()
	if err != nil {
		return n, err
	}
	if err = startup.Err(); err != nil {
		return n, err
	}
	id, live, e := processIdentity(n.client.cmd.Process.Pid)
	if e != nil || !live {
		return n, errors.New("native proxy identity unavailable")
	}
	n.Ownership.Client = OwnedProcess{PID: n.client.cmd.Process.Pid, Identity: id}
	n.Ownership.ProcessGroup = n.client.cmd.Process.Pid
	if err = record(n.Ownership); err != nil {
		return n, err
	}
	raw, _ := json.Marshal(n.Ownership)
	n.marked, err = storage.WriteCommitted(n.fence, raw)
	if err != nil {
		return n, err
	}
	if n.checkpoint != nil {
		if err = n.checkpoint(NativeCheckpoint{Version: 1, Ownership: n.Ownership, Phase: "dispatch-enabled", UpdatedAt: time.Now().UTC()}); err != nil {
			return n, err
		}
	}
	n.sessionReady = true
	permissions, _, e := n.call(startup, "check_permissions", map[string]any{"prompt": false})
	if e != nil {
		return n, e
	}
	source, _ := permissions["source"].(map[string]any)
	if permissions["accessibility"] != true || permissions["screen_recording"] != true || source["attribution"] != "driver-daemon" || source["bundle_id"] != "com.trycua.driver" || source["pid"] != float64(n.Ownership.Daemon.PID) {
		return n, errors.New("CuaDriver app-daemon native permissions required")
	}
	wins, e := n.windows(startup)
	if e != nil {
		return n, e
	}
	if len(wins) != 1 {
		return n, errors.New("exactly one configured native app window required")
	}
	n.Binding.PID = wins[0].PID
	n.Binding.WindowID = wins[0].ID
	id, live, e = processIdentity(n.Binding.PID)
	if e != nil || !live {
		return n, errors.New("native app kernel identity unavailable")
	}
	n.Binding.ProcessIdentity = id
	// Admission requires actual bound pixels and a grounded tree, not TCC booleans.
	_, _, err = n.observe(startup)
	return n, err
}

type nativeWindow struct {
	ID    int    `json:"window_id"`
	PID   int    `json:"pid"`
	Title string `json:"title"`
}

func (n *Native) windows(ctx context.Context) ([]nativeWindow, error) {
	data, _, err := n.call(ctx, "list_windows", map[string]any{"app": n.Binding.BundleID})
	if err != nil {
		return nil, err
	}
	raw, _ := json.Marshal(data)
	var payload struct {
		Windows []nativeWindow `json:"windows"`
	}
	if json.Unmarshal(raw, &payload) != nil {
		return nil, errors.New("invalid native window list")
	}
	matches := []nativeWindow{}
	for _, w := range payload.Windows {
		if w.Title == n.Binding.WindowTitle && w.PID > 1 && w.ID > 0 {
			matches = append(matches, w)
		}
	}
	return matches, nil
}
func (n *Native) verify(ctx context.Context) error {
	id, live, err := processIdentity(n.Binding.PID)
	if err != nil || !live || id != n.Binding.ProcessIdentity {
		return errors.New("native app process identity changed")
	}
	data, _, err := n.call(ctx, "list_apps", map[string]any{})
	if err != nil {
		return err
	}
	raw, _ := json.Marshal(data)
	var apps struct {
		Apps []struct {
			PID      int    `json:"pid"`
			BundleID string `json:"bundle_id"`
			Running  bool   `json:"running"`
		} `json:"apps"`
	}
	if json.Unmarshal(raw, &apps) != nil {
		return errors.New("invalid app identity report")
	}
	exact := 0
	for _, app := range apps.Apps {
		if app.PID == n.Binding.PID && app.BundleID == n.Binding.BundleID && app.Running {
			exact++
		}
	}
	if exact != 1 {
		return errors.New("native app bundle identity changed")
	}
	wins, err := n.windows(ctx)
	if err != nil {
		return err
	}
	if len(wins) != 1 || wins[0].PID != n.Binding.PID || wins[0].ID != n.Binding.WindowID {
		return errors.New("native app window binding changed")
	}
	return nil
}
func (n *Native) call(ctx context.Context, tool string, args map[string]any) (map[string]any, []Image, error) {
	if n.uncertain != nil {
		return nil, nil, n.uncertain
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := n.verifyDaemon(ctx); err != nil {
		n.uncertain = err
		n.cancel()
		return nil, nil, err
	}
	args["session"] = n.Ownership.Session
	type reply struct {
		data   map[string]any
		images []Image
		err    error
	}
	ch := make(chan reply, 1)
	go func() { d, i, e := n.client.CallMedia(tool, args); ch <- reply{d, i, e} }()
	select {
	case r := <-ch:
		if ctx.Err() != nil {
			n.uncertain = ctx.Err()
			n.cancel()
			return nil, nil, n.uncertain
		}
		if err := n.verifyDaemon(ctx); err != nil {
			n.uncertain = err
			n.cancel()
			return nil, nil, err
		}
		return r.data, r.images, r.err
	case <-ctx.Done():
		n.uncertain = ctx.Err()
		n.cancel()
		<-ch
		return nil, nil, n.uncertain
	}
}
func (n *Native) verifyDaemon(ctx context.Context) error {
	peer, err := nativeSocketPeer(ctx, n.Ownership.Socket)
	if err != nil || peer != n.Ownership.Daemon {
		return errors.Join(errors.New("native daemon identity changed or unavailable"), err)
	}
	return nil
}
func (n *Native) Observe(ctx context.Context) (NativeSnapshot, []Image, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.observe(ctx)
}
func (n *Native) observe(ctx context.Context) (NativeSnapshot, []Image, error) {
	n.last = NativeSnapshot{}
	if err := n.verify(ctx); err != nil {
		return NativeSnapshot{}, nil, err
	}
	data, images, err := n.call(ctx, "get_window_state", map[string]any{"pid": n.Binding.PID, "window_id": n.Binding.WindowID, "tree_format": "elements", "include_screenshot": true, "max_elements": 500, "max_depth": 25, "timeout_ms": 5000})
	if err != nil {
		return NativeSnapshot{}, nil, err
	}
	raw, _ := json.Marshal(data)
	var snap NativeSnapshot
	if json.Unmarshal(raw, &snap) != nil {
		return snap, nil, errors.New("invalid native snapshot")
	}
	snap, err = filterNativeSnapshot(n.Binding, snap, images)
	if err != nil {
		return NativeSnapshot{}, nil, err
	}
	if err = n.verify(ctx); err != nil {
		return NativeSnapshot{}, nil, err
	}
	n.last = snap
	return snap, images, nil
}

// Driver may include the application's global menu bar. Keep only descendants
// of the exact configured AXWindow so menu/system refs cannot become authority.
func filterNativeSnapshot(binding NativeBinding, snap NativeSnapshot, images []Image) (NativeSnapshot, error) {
	bad := errors.New("native snapshot requires bound window pixels and valid window descendants")
	if snap.PID != binding.PID || snap.WindowID != binding.WindowID || snap.WindowTitle != binding.WindowTitle || !nativeSnapshotID.MatchString(snap.ID) || !snap.ScreenshotValid || snap.CaptureID == "" || len(images) != 1 || images[0].MimeType != "image/png" || images[0].Data == "" || len(images[0].Data) > 12<<20 || len(snap.Nodes) > 500 {
		return NativeSnapshot{}, bad
	}
	decoded, err := base64.StdEncoding.DecodeString(images[0].Data)
	if err != nil {
		return NativeSnapshot{}, bad
	}
	cfg, err := png.DecodeConfig(bytes.NewReader(decoded))
	if err != nil || cfg.Width != snap.ScreenshotWidth || cfg.Height != snap.ScreenshotHeight || cfg.Width < 1 || cfg.Height < 1 || cfg.Width > 8192 || cfg.Height > 8192 || cfg.Width*cfg.Height > 32<<20 {
		return NativeSnapshot{}, bad
	}
	roots := 0
	root := -1
	seen := map[int]bool{}
	admitted := map[int]bool{}
	nodes := []NativeNode{}
	for _, node := range snap.Nodes {
		if node.Index < 0 || seen[node.Index] || node.Token != snap.ID+":"+strconv.Itoa(node.Index) {
			return NativeSnapshot{}, bad
		}
		seen[node.Index] = true
		if node.Role == "AXWindow" && node.Label == binding.WindowTitle && node.Parent == nil {
			roots++
			root = node.Index
			admitted[root] = true
			nodes = append(nodes, node)
			continue
		}
		if node.Parent != nil && admitted[*node.Parent] {
			admitted[node.Index] = true
			nodes = append(nodes, node)
		}
	}
	if roots != 1 || len(nodes) < 2 {
		return NativeSnapshot{}, bad
	}
	snap.Nodes = nodes
	return snap, nil
}

// NativeAction records input delivery separately from verified app outcome.
// An unverifiable press is never retried; callers must inspect a fresh snapshot.
type NativeAction struct {
	Dispatched      bool   `json:"dispatched"`
	Effect          string `json:"effect"`
	OutcomeVerified bool   `json:"outcome_verified"`
}

func (n *Native) Act(ctx context.Context, snapshot, token, action, value string) (NativeAction, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	var result NativeAction
	node, err := nativeActionNode(n.last, snapshot, token, action, value)
	if err != nil {
		return result, err
	}
	n.last = NativeSnapshot{}
	if err = n.verify(ctx); err != nil {
		return result, err
	}
	args := map[string]any{"pid": n.Binding.PID, "window_id": n.Binding.WindowID, "element_token": node.Token}
	tool := "click"
	if action == "set_value" {
		tool = "set_value"
		args["value"] = value
	} else {
		args["action"] = "press"
	}
	data, _, err := n.call(ctx, tool, args)
	if err != nil {
		return result, err
	}
	effect, _ := data["effect"].(string)
	if effect != "confirmed" && effect != "unverifiable" {
		return result, errors.New("native action delivery status unavailable; outcome uncertain")
	}
	result = NativeAction{Dispatched: true, Effect: effect, OutcomeVerified: effect == "confirmed"}
	return result, n.verify(ctx)
}

func nativeActionNode(snap NativeSnapshot, snapshot, token, action, value string) (NativeNode, error) {
	bad := errors.New("fresh bounded native window element required")
	if snapshot == "" || snapshot != snap.ID || (action != "press" && action != "set_value") || len(value) > 4096 || !utf8.ValidString(value) || strings.ContainsRune(value, 0) {
		return NativeNode{}, bad
	}
	for _, node := range snap.Nodes {
		if node.Token != token {
			continue
		}
		f := node.Frame
		b := snap.WindowBounds
		if node.Enabled == nil || !*node.Enabled || !finiteNative(f.X, f.Y, f.W, f.H, b.X, b.Y, b.Width, b.Height) || f.W <= 0 || f.H <= 0 || b.Width <= 0 || b.Height <= 0 || f.X < b.X || f.Y < b.Y || f.X+f.W > b.X+b.Width || f.Y+f.H > b.Y+b.Height {
			return NativeNode{}, bad
		}
		if action == "set_value" {
			if node.Role != "AXTextField" && node.Role != "AXTextArea" {
				return NativeNode{}, bad
			}
		} else {
			found := false
			for _, a := range node.Actions {
				found = found || a == "AXPress"
			}
			if !found {
				return NativeNode{}, bad
			}
		}
		return node, nil
	}
	return NativeNode{}, bad
}
func finiteNative(values ...float64) bool {
	for _, v := range values {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return false
		}
	}
	return true
}
func (n *Native) Close() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.once.Do(func() {
		if n.client != nil {
			if n.sessionReady {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				data, _, err := n.call(ctx, "end_session", map[string]any{})
				cancel()
				if err != nil || data["active"] != false || data["session"] != n.Ownership.Session {
					n.closeErr = &NativeCleanupError{Err: errors.Join(errors.New("session end not acknowledged"), err)}
				}
			}
			err := n.client.Close()
			if err != nil {
				n.closeErr = errors.Join(n.closeErr, &NativeCleanupError{Err: err})
			}
			if n.Ownership.Client.PID > 1 {
				if err = verifyNativeProxyExit(n.Ownership); err != nil {
					n.closeErr = errors.Join(n.closeErr, &NativeCleanupError{Err: err})
				}
			}
		}
		n.cancel()
		if n.closeErr == nil && n.checkpoint != nil && validNativeProcess(n.Ownership.Client) {
			cp := NativeCheckpoint{Version: 1, Ownership: n.Ownership, Phase: "closed", UpdatedAt: time.Now().UTC(), NoToolsDispatched: !n.sessionReady, SessionEndAcknowledged: n.sessionReady}
			if e := n.checkpoint(cp); e != nil {
				n.closeErr = &NativeCleanupError{Err: e}
			}
		}
		if n.marked && n.closeErr == nil {
			raw, e := os.ReadFile(n.fence)
			var recorded NativeOwnership
			if e == nil && json.Unmarshal(raw, &recorded) == nil && recorded == n.Ownership {
				e = os.Remove(n.fence)
				if e == nil {
					var d *os.File
					d, e = os.Open(filepath.Dir(n.fence))
					if e == nil {
						e = d.Sync()
						d.Close()
					}
					if e != nil {
						storage.WriteJSON(n.fence, n.Ownership)
					}
				}
			} else {
				e = errors.New("native cleanup fence differs from owned session")
			}
			if e != nil {
				n.closeErr = &NativeCleanupError{Err: e}
			}
		}
		if n.lease != nil {
			n.closeErr = errors.Join(n.closeErr, n.lease.Unlock())
			n.lease.Close()
		}
	})
	return n.closeErr
}
func (n *Native) String() string {
	return fmt.Sprintf("%s window %d pid %d", n.Binding.BundleID, n.Binding.WindowID, n.Binding.PID)
}
