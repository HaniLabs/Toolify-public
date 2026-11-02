package collector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/gorilla/websocket"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

type Scope struct {
	RunID, AccountID, EnvironmentID string
	ProcessID                       int
}
type Collector interface {
	Start(context.Context) error
	Stop() (evidence.Coverage, error)
}
type CDP struct {
	eventMu                 sync.Mutex
	Modules                 []string
	Origins                 []string
	BrowserVersion          map[string]any
	TargetID                string
	TargetType              string
	sessionID               string
	parent                  *CDP // transport root, not the attachment parent
	attachmentParentTarget  string
	attachmentParentSession string
	workerDepth             int
	websockets              map[string]*websocketObservation
	eventSources            map[string]*eventSourceObservation
	children                map[string]*CDP
	childStarts             sync.WaitGroup
	detachOnce              sync.Once
	stopOnce                sync.Once
	stopErr                 error
	workerState             string
	pendingSessions         map[int]string
	domains                 []string
	queue                   chan func(context.Context)
	extractors              sync.WaitGroup
	budget                  *captureBudget
	stopping                bool
	Endpoint                string
	Scope                   Scope
	Store                   *evidence.Store
	conn                    *websocket.Conn
	mu                      sync.Mutex
	write                   sync.Mutex
	id                      int
	pending                 map[int]chan packet
	done                    chan struct{}
	bodies                  sync.WaitGroup
	action                  string
	actionStart             time.Time
	coverage                evidence.Coverage
	err                     error
	links                   map[string][]evidence.Link
	offset                  float64
}
type packet struct {
	SessionID string          `json:"sessionId,omitempty"`
	ID        int             `json:"id"`
	Method    string          `json:"method"`
	Params    map[string]any  `json:"params"`
	Result    json.RawMessage `json:"result"`
	Error     any             `json:"error"`
}

func (c *CDP) Start(ctx context.Context) error {
	if len(c.Modules) == 0 {
		c.Modules = append([]string{}, DefaultModules...)
	}
	if e := ValidateModules(c.Modules); e != nil {
		return e
	}
	u, e := url.Parse(c.Endpoint)
	if e != nil {
		return e
	}
	ip := net.ParseIP(u.Hostname())
	if u.Scheme != "ws" || ip == nil || !ip.IsLoopback() {
		return errors.New("CDP requires explicit loopback ws endpoint; remote hosts must use authenticated tunnel")
	}
	conn, _, e := websocket.DefaultDialer.DialContext(ctx, c.Endpoint, nil)
	if e != nil {
		return e
	}
	c.conn = conn
	c.pending = map[int]chan packet{}
	c.pendingSessions = map[int]string{}
	c.children = map[string]*CDP{}
	c.initialize()
	conn.SetReadLimit(8 << 20)
	go c.read()
	targetRaw, targetErr := c.call(ctx, "Target.getTargetInfo", map[string]any{})
	var targetResult struct {
		Info map[string]any `json:"targetInfo"`
	}
	if targetErr == nil {
		targetErr = json.Unmarshal(targetRaw, &targetResult)
	}
	if targetErr == nil && str(targetResult.Info, "targetId") != "" && str(targetResult.Info, "type") == "page" {
		c.TargetID = str(targetResult.Info, "targetId")
		c.TargetType = "page"
	} else if c.enabled("cdp-workers") {
		c.Stop()
		return errors.New("worker capture requires CDP-attested page target identity")
	}
	if e = c.enableDomains(ctx); e != nil {
		c.Stop()
		return e
	}
	version, versionErr := c.call(ctx, "Browser.getVersion", map[string]any{})
	if versionErr == nil {
		json.Unmarshal(version, &c.BrowserVersion)
	} else {
		c.BrowserVersion = map[string]any{"missing_reason": versionErr.Error()}
	}
	if c.enabled("cdp-workers") {
		if c.TargetID == "" {
			c.Stop()
			return errors.New("worker capture requires the owned page target ID")
		}
		_, e = c.call(ctx, "Target.setAutoAttach", workerAutoAttach(true))
		if e != nil {
			c.Stop()
			return fmt.Errorf("dedicated worker attachment unavailable: %w", e)
		}
		c.mu.Lock()
		c.coverage.Modules["cdp-workers"] = "enabled"
		c.coverage.Limitations = append(c.coverage.Limitations, "At most 16 dedicated worker sessions across four attachment levels; no debugger pausing; startup events before domain/recursive attachment enable can be missed")
		c.mu.Unlock()
	}
	return nil
}
func (c *CDP) initialize() {
	c.done = make(chan struct{})
	c.links = map[string][]evidence.Link{}
	if c.parent == nil {
		c.budget = &captureBudget{sources: map[string]bool{}}
	} else {
		c.budget = c.parent.budget
	}
	c.queue = make(chan func(context.Context), 64)
	for i := 0; i < 4; i++ {
		c.extractors.Add(1)
		go func() {
			defer c.extractors.Done()
			for fn := range c.queue {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				fn(ctx)
				cancel()
				c.bodies.Done()
			}
		}()
	}
	c.coverage = evidence.Coverage{Collector: "cdp-network", Started: time.Now().UTC(), Limitations: []string{"Page and optionally bounded dedicated-worker descendants; other tabs, shared/service workers and pre-start traffic excluded", "Action links inferred from observation window; not proof of causality", "Bodies capped at 1 MiB; binary and non-JSON bodies protected only", "Process is browser owner; per-request renderer/helper PID unavailable"}}
	c.coverage.Collector = "cdp-browser"
	c.coverage.Modules = map[string]string{}
	c.coverage.Missing = map[string]uint64{}
	c.coverage.Limitations = append(c.coverage.Limitations, "Console free text and object descriptions protected; no object/property evaluation", "Sources restricted to configured origins; per capture max 128 sources, 1 MiB each; extraction concurrency 4 per target", "Debugger/Runtime enable may replay prior page state; observation time is not original execution time")
	if c.enabled("cdp-eventsource") {
		c.coverage.Limitations = append(c.coverage.Limitations, "EventSource messages require an observed configured-origin request and matching successful text/event-stream response; pre-start streams, fetch-based streaming and application causality excluded", "EventSource capture shares 32 request admissions, 4096 records and 8 MiB raw artifacts across targets; each record capped at 1 MiB; omissions counted; event IDs/names and text are protected, structured JSON key-redacted", "Stream end is recorded only when the protocol reports loadingFinished/loadingFailed; capture stop does not prove stream completion; browser reconnects are separate requests without inferred continuity")
	}
	if c.enabled("cdp-websocket") {
		c.coverage.Limitations = append(c.coverage.Limitations, "WebSockets require an observed creation at a configured ws/wss-equivalent origin; pre-existing sockets, message reassembly, request/reply causality and WebTransport excluded", "WebSocket capture shares limits across page/workers: 32 connections, 4096 events, 1 MiB per raw event and 8 MiB total protected raw events; omissions counted", "WebSocket JSON objects/arrays use key-based redaction; unknown free-text secrets within JSON are not reliably recognized; handshake headers, scalar text and binary payloads protected")
	}
}
func (c *CDP) enableDomains(ctx context.Context) error {
	for _, module := range AvailableModules {
		c.coverage.Modules[module] = "disabled"
	}
	for _, module := range c.Modules {
		domains := []string{}
		switch module {
		case "cdp-network", "cdp-websocket", "cdp-eventsource":
			domains = []string{"Network"}
		case "cdp-console":
			domains = []string{"Runtime"}
		case "cdp-resources":
			domains = []string{"Page", "Debugger"}
			if c.parent != nil {
				domains = []string{"Debugger"}
			}
		case "cdp-workers":
			continue
		}
		for _, domain := range domains {
			alreadyEnabled := false
			for _, enabled := range c.domains {
				alreadyEnabled = alreadyEnabled || enabled == domain
			}
			if alreadyEnabled {
				continue
			}
			params := map[string]any{}
			if domain == "Network" {
				params = map[string]any{"maxTotalBufferSize": 8 << 20, "maxResourceBufferSize": 1 << 20}
			}
			if domain == "Debugger" {
				params["maxScriptsCacheSize"] = 8 << 20
			}
			if _, e := c.call(ctx, domain+".enable", params); e != nil {
				return e
			}
			c.domains = append(c.domains, domain)
		}
		c.mu.Lock()
		c.coverage.Modules[module] = "enabled"
		c.mu.Unlock()
	}
	return nil
}
func (c *CDP) BeginAction(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.action = id
	c.actionStart = time.Now().UTC()
}
func (c *CDP) EndAction() { c.mu.Lock(); defer c.mu.Unlock(); c.action = "" }
func (c *CDP) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	root := c
	if c.parent != nil {
		root = c.parent
	}
	root.mu.Lock()
	root.id++
	id := root.id
	ch := make(chan packet, 1)
	root.pending[id] = ch
	root.pendingSessions[id] = c.sessionID
	root.mu.Unlock()
	defer func() { root.mu.Lock(); delete(root.pending, id); delete(root.pendingSessions, id); root.mu.Unlock() }()
	command := map[string]any{"id": id, "method": method, "params": params}
	if c.sessionID != "" {
		command["sessionId"] = c.sessionID
	}
	root.write.Lock()
	e := root.conn.WriteJSON(command)
	root.write.Unlock()
	if e != nil {
		return nil, e
	}
	select {
	case r := <-ch:
		if r.Error != nil {
			return nil, fmt.Errorf("CDP %s: %v", method, r.Error)
		}
		return r.Result, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.done:
		return nil, errors.New("CDP target disconnected")
	case <-root.done:
		return nil, errors.New("CDP transport disconnected")
	}
}
func (c *CDP) read() {
	defer close(c.done)
	for {
		var p packet
		if e := c.conn.ReadJSON(&p); e != nil {
			c.mu.Lock()
			if !websocket.IsCloseError(e, websocket.CloseNormalClosure) && !strings.Contains(e.Error(), "closed network connection") {
				c.err = e
			}
			c.mu.Unlock()
			return
		}
		if p.ID != 0 {
			c.mu.Lock()
			ch := c.pending[p.ID]
			if c.pendingSessions[p.ID] != p.SessionID {
				ch = nil
			}
			c.mu.Unlock()
			if ch != nil {
				select {
				case ch <- p:
				default:
				}
			}
			continue
		}
		if p.Method == "Target.attachedToTarget" || p.Method == "Target.detachedFromTarget" {
			c.observeTarget(p)
			continue
		}
		target := c
		if p.SessionID != "" {
			c.mu.Lock()
			target = c.children[p.SessionID]
			if target == nil {
				c.coverage.Missing["events from unobserved target session"]++
			}
			c.mu.Unlock()
		}
		if target != nil {
			target.observePacket(p)
		}
	}
}
func (c *CDP) observePacket(p packet) {
	c.eventMu.Lock()
	defer c.eventMu.Unlock()
	c.mu.Lock()
	stopping := c.stopping
	detached := c.workerState == "detached" || c.workerState == "parent_detached"
	if detached {
		c.coverage.Missing["events after target detach"]++
	}
	if stopping {
		c.coverage.Missing["events after stop boundary"]++
	}
	c.mu.Unlock()
	if stopping || detached {
		return
	}
	if strings.HasPrefix(p.Method, "Network.") {
		if c.enabled("cdp-eventsource") {
			c.observeEventSource(p)
		}
		if strings.HasPrefix(p.Method, "Network.webSocket") {
			if c.enabled("cdp-websocket") {
				c.observeWebsocket(p)
			}
		} else if c.enabled("cdp-network") {
			c.observe(p)
		}
	} else {
		c.observeBrowser(p)
	}
}

func str(m map[string]any, k string) string         { s, _ := m[k].(string); return s }
func num(m map[string]any, k string) float64        { v, _ := m[k].(float64); return v }
func obj(m map[string]any, k string) map[string]any { v, _ := m[k].(map[string]any); return v }
func (c *CDP) observe(p packet) {
	params := p.Params
	rid := str(params, "requestId")
	now := time.Now().UTC()
	clock := evidence.Clock{Source: "host-receive", Normalized: now, Basis: "receive-time only; source clock absent"}
	actionLinks := c.actionLinks()
	c.mu.Lock()
	if p.Method == "Network.requestWillBeSent" {
		if wall, mono := num(params, "wallTime"), num(params, "timestamp"); wall > 0 && mono > 0 {
			c.offset = wall - mono
		}
		if len(actionLinks) > 0 {
			c.links[rid] = actionLinks
		}
	}
	links := append([]evidence.Link(nil), c.links[rid]...)
	offset := c.offset
	c.mu.Unlock()
	if ts := num(params, "timestamp"); ts > 0 {
		clock.Source = "cdp-monotonic"
		clock.Value = ts
		clock.Unit = "seconds"
		if offset != 0 {
			clock.Normalized = time.Unix(0, int64((ts+offset)*1e9)).UTC()
			clock.Basis = "CDP request wallTime minus monotonic timestamp; uncertainty not measured"
			clock.UncertaintyMS = -1
		} else {
			clock.Basis = "unaligned source clock; normalized is receive-time"
			clock.UncertaintyMS = -1
		}
	}
	data := map[string]any{"protocol_event": p.Method}
	switch p.Method {
	case "Network.requestWillBeSent":
		r := obj(params, "request")
		data["url"] = r["url"]
		data["method"] = r["method"]
		data["headers"] = r["headers"]
		if body, ok := r["postData"].(string); ok {
			var v any
			if json.Unmarshal([]byte(body), &v) == nil {
				data["body"] = v
			} else {
				data["body_omitted"] = "non-JSON request data"
			}
		}
		data["initiator"] = params["initiator"]
		data["resource_type"] = params["type"]
	case "Network.responseReceived":
		r := obj(params, "response")
		for _, k := range []string{"url", "status", "headers", "mimeType", "fromDiskCache", "fromServiceWorker"} {
			data[k] = r[k]
		}
	case "Network.loadingFinished":
		data["encoded_bytes"] = params["encodedDataLength"]
	case "Network.loadingFailed":
		data["error"] = params["errorText"]
		data["canceled"] = params["canceled"]
	default:
		return
	}
	raw, _ := json.Marshal(p)
	c.append(evidence.Event{Kind: p.Method, RequestID: rid, Clock: clock, Links: links, Data: data}, raw)
	if p.Method == "Network.loadingFinished" {
		c.extract("Network.body", map[string]any{"request_id": rid}, func(ctx context.Context) {
			raw, e := c.call(ctx, "Network.getResponseBody", map[string]any{"requestId": rid})
			data := map[string]any{}
			if e != nil {
				data["missing_reason"] = e.Error()
			} else {
				var body struct {
					Body   string `json:"body"`
					Base64 bool   `json:"base64Encoded"`
				}
				json.Unmarshal(raw, &body)
				if len(body.Body) > 1<<20 {
					data["missing_reason"] = "body exceeds 1 MiB"
					raw = nil
				} else {
					data["bytes"] = len(body.Body)
					var v any
					if !body.Base64 && json.Unmarshal([]byte(body.Body), &v) == nil {
						data["body"] = v
					} else {
						data["body_omitted"] = "binary or non-JSON content; protected raw artifact"
					}
				}
			}
			if data["missing_reason"] != nil {
				c.mu.Lock()
				c.coverage.Missing["response body unavailable"]++
				c.mu.Unlock()
			}
			c.append(evidence.Event{Kind: "Network.body", RequestID: rid, Clock: clock, Links: links, Data: data}, raw)
		})
	}
}
func (c *CDP) append(v evidence.Event, raw []byte) {
	v.RunID = c.Scope.RunID
	v.AccountID = c.Scope.AccountID
	v.EnvironmentID = c.Scope.EnvironmentID
	v.ProcessID = c.Scope.ProcessID
	v.TargetID = c.TargetID
	v.TargetType = c.TargetType
	v.SessionID = c.sessionID
	_, e := c.Store.Append(v, raw)
	c.mu.Lock()
	defer c.mu.Unlock()
	if e != nil {
		c.coverage.Dropped++
		c.err = e
	} else {
		c.coverage.Events++
	}
}
func (c *CDP) Stop() (evidence.Coverage, error) {
	c.stopOnce.Do(func() { c.stopErr = c.stop() })
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.coverage, c.stopErr
}
func (c *CDP) stop() error {
	if c.conn == nil {
		return errors.New("not started")
	}
	c.eventMu.Lock()
	c.mu.Lock()
	c.stopping = true
	c.mu.Unlock()
	c.eventMu.Unlock()
	// No more child setup can be added after stopping is set under the same mutex.
	c.childStarts.Wait()
	if c.parent == nil {
		// Drain targets together so each target's bounded queue does not add a
		// separate serial shutdown delay while other targets keep admitting work.
		var stops sync.WaitGroup
		for _, child := range c.children {
			stops.Add(1)
			go func() { defer stops.Done(); child.Stop() }()
		}
		stops.Wait()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for _, domain := range c.domains {
		_, _ = c.call(ctx, domain+".disable", map[string]any{})
	}
	c.bodies.Wait()
	close(c.queue)
	c.extractors.Wait()
	if c.parent == nil {
		if c.enabled("cdp-workers") {
			_, _ = c.call(ctx, "Target.setAutoAttach", map[string]any{"autoAttach": false, "waitForDebuggerOnStart": false, "flatten": true})
		}
		c.conn.Close()
		<-c.done
		// The reader and all child extraction/setup have ended. Aggregate immutable
		// target snapshots only now, including detach events received during drain.
		for _, child := range c.children {
			coverage, err := child.Stop()
			c.coverage.Events += coverage.Events
			c.coverage.Dropped += coverage.Dropped
			for reason, count := range coverage.Missing {
				c.coverage.Missing[reason] += count
			}
			c.coverage.Targets = append(c.coverage.Targets, evidence.TargetCoverage{ParentTargetID: child.attachmentParentTarget, ParentSessionID: child.attachmentParentSession, Depth: child.workerDepth, TargetID: child.TargetID, SessionID: child.sessionID, Type: child.TargetType, State: child.workerState, Modules: coverage.Modules, Events: coverage.Events, Dropped: coverage.Dropped, Missing: coverage.Missing})
			if err != nil {
				c.err = errors.Join(c.err, err)
			}
		}

	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.coverage.Stopped = time.Now().UTC()
	return c.err
}

// Cookies returns session material only to the coordinator's protected handoff.
// It is deliberately absent from agent evidence/query tools.
func (c *CDP) Cookies(ctx context.Context, origin string) (json.RawMessage, error) {
	return c.CookiesForURLs(ctx, []string{origin})
}

// CookiesForURLs retrieves applicability metadata for a bounded set of same-
// origin identity/operation URLs. It is private coordinator input, never evidence.
func (c *CDP) CookiesForURLs(ctx context.Context, endpoints []string) (json.RawMessage, error) {
	if len(endpoints) < 1 || len(endpoints) > 33 {
		return nil, errors.New("cookie query requires 1..33 URLs")
	}
	origin := ""
	for _, endpoint := range endpoints {
		u, err := url.Parse(endpoint)
		if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" || len(endpoint) > 4096 || (u.Scheme != "http" && u.Scheme != "https") {
			return nil, errors.New("invalid cookie query URL")
		}
		current := u.Scheme + "://" + u.Host
		if origin != "" && current != origin {
			return nil, errors.New("cookie query origins differ")
		}
		origin = current
	}
	return c.call(ctx, "Network.getCookies", map[string]any{"urls": append([]string(nil), endpoints...)})
}
