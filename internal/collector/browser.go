package collector

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

var AvailableModules = []string{"cdp-network", "cdp-console", "cdp-resources", "cdp-workers", "cdp-websocket", "cdp-eventsource"}

var DefaultModules = []string{"cdp-network", "cdp-console", "cdp-resources"}

func ValidateModules(modules []string) error {
	seen := map[string]bool{}
	for _, name := range modules {
		if name != "cdp-network" && name != "cdp-console" && name != "cdp-resources" && name != "cdp-workers" && name != "cdp-websocket" && name != "cdp-eventsource" {
			return errors.New("unsupported collector: " + name)
		}
		if seen[name] {
			return errors.New("duplicate collector: " + name)
		}
		seen[name] = true
	}
	return nil
}
func (c *CDP) enabled(name string) bool {
	for _, m := range c.Modules {
		if m == name {
			return true
		}
	}
	return false
}
func (c *CDP) allowedResource(value string) bool {
	u, e := url.Parse(value)
	if e != nil || u.User != nil {
		return false
	}
	for _, origin := range c.Origins {
		if origin == u.Scheme+"://"+u.Host {
			return true
		}
	}
	return false
}
func digest(raw []byte) string { h := sha256.Sum256(raw); return hex.EncodeToString(h[:]) }
func (c *CDP) actionLinks() []evidence.Link {
	if c.parent != nil {
		return c.parent.actionLinks()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.action == "" {
		return nil
	}
	return []evidence.Link{{ActionID: c.action, Basis: "protocol event observed during action window; timing only", Status: "inferred"}}
}

// CurrentActionLinks shares only the coordinator's timing window with optional
// platform observers; it does not establish a causal process/request link.
func (c *CDP) CurrentActionLinks() []evidence.Link { return c.actionLinks() }

// CDP Runtime timestamps are Unix milliseconds, unlike Network monotonic seconds.
func runtimeClock(ts float64) evidence.Clock {
	now := time.Now().UTC()
	if ts <= 0 {
		return evidence.Clock{Source: "host-receive", Normalized: now, Basis: "source clock absent", UncertaintyMS: -1}
	}
	return evidence.Clock{Source: "cdp-runtime-wall", Value: ts, Unit: "unix-milliseconds", Normalized: time.Unix(0, int64(ts*1e6)).UTC(), Basis: "CDP Runtime.Timestamp; not Network.MonotonicTime", UncertaintyMS: -1}
}
func safeArgument(arg map[string]any) map[string]any {
	out := map[string]any{"type": arg["type"], "subtype": arg["subtype"]}
	value, ok := arg["value"]
	if s, isString := value.(string); isString {
		var parsed any
		if json.Unmarshal([]byte(s), &parsed) == nil {
			out["json_value"] = evidence.Redact(parsed)
		} else {
			out["text_bytes"] = len(s)
			out["sha256"] = digest([]byte(s))
			out["value_omitted"] = "free text retained in protected original"
		}
	} else if ok {
		out["value"] = evidence.Redact(value)
	}
	if description, ok := arg["description"].(string); ok {
		out["description_bytes"] = len(description)
	}
	return out
}
func (c *CDP) observeBrowser(p packet) {
	links := c.actionLinks()
	raw, _ := json.Marshal(p)
	switch p.Method {
	case "Runtime.consoleAPICalled":
		if !c.enabled("cdp-console") {
			return
		}
		args := []any{}
		if values, ok := p.Params["args"].([]any); ok {
			for _, v := range values {
				if arg, ok := v.(map[string]any); ok {
					args = append(args, safeArgument(arg))
				}
			}
		}
		c.append(evidence.Event{Kind: p.Method, Links: links, Clock: runtimeClock(num(p.Params, "timestamp")), Data: map[string]any{"type": p.Params["type"], "execution_context_id": p.Params["executionContextId"], "arguments": args, "stack_trace": p.Params["stackTrace"], "value_policy": "no object evaluation or free-text disclosure"}}, raw)
	case "Runtime.exceptionThrown":
		if !c.enabled("cdp-console") {
			return
		}
		d := obj(p.Params, "exceptionDetails")
		c.append(evidence.Event{Kind: p.Method, Links: links, Clock: runtimeClock(num(p.Params, "timestamp")), Data: map[string]any{"exception_id": d["exceptionId"], "url": d["url"], "line": d["lineNumber"], "column": d["columnNumber"], "execution_context_id": d["executionContextId"], "exception": safeArgument(obj(d, "exception")), "stack_trace": d["stackTrace"]}}, raw)
	case "Debugger.scriptParsed", "Debugger.scriptFailedToParse":
		if !c.enabled("cdp-resources") || !c.allowedResource(str(p.Params, "url")) {
			return
		}
		data := map[string]any{"script_id": p.Params["scriptId"], "url": p.Params["url"], "execution_context_id": p.Params["executionContextId"], "start_line": p.Params["startLine"], "end_line": p.Params["endLine"], "protocol_hash": p.Params["hash"], "length": p.Params["length"]}
		c.append(evidence.Event{Kind: p.Method, Links: links, Data: data}, raw)
		if p.Method == "Debugger.scriptParsed" {
			c.readScript(p.Params, links)
		}
	case "Page.loadEventFired":
		if c.enabled("cdp-resources") {
			c.readResourceTree(links)
		}
	}
}

type captureBudget struct {
	mu                   sync.Mutex
	extractions          int
	sources              map[string]bool
	websocketConnections int
	websocketEvents      int
	websocketBytes       int
	eventsourceRequests  int
	eventsourceEvents    int
	eventsourceBytes     int
}

func (c *CDP) captureBudget() *captureBudget {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.budget == nil {
		c.budget = &captureBudget{sources: map[string]bool{}}
	}
	return c.budget
}

// Cap concurrent protocol reads and total per-run extraction. Overflow is explicit
// evidence, rather than unbounded goroutines or a silently incomplete trace.
func (c *CDP) extract(kind string, data map[string]any, fn func(context.Context)) {
	budget := c.captureBudget()
	budget.mu.Lock()
	c.mu.Lock()
	reason := ""
	if c.stopping {
		reason = "collector stopping"
	} else if budget.extractions >= 4096 {
		reason = "per-run extraction limit reached"
	} else if len(c.queue) >= cap(c.queue) {
		reason = "64-entry extraction queue full"
	} else {
		c.bodies.Add(1)
		budget.extractions++
		c.queue <- fn
	}
	if reason != "" {
		c.coverage.Missing[reason]++
	}
	c.mu.Unlock()
	budget.mu.Unlock()
	if reason != "" {
		copy := map[string]any{}
		for k, v := range data {
			copy[k] = v
		}
		copy["missing_reason"] = reason
		c.append(evidence.Event{Kind: kind, Data: copy}, nil)
		return
	}
}
func (c *CDP) sourceBudget(key string) string {
	budget := c.captureBudget()
	budget.mu.Lock()
	defer budget.mu.Unlock()
	key = c.sessionID + "\x00" + key
	if budget.sources[key] {
		return "duplicate"
	}
	if len(budget.sources) >= 128 {
		return "128-source budget reached"
	}
	budget.sources[key] = true
	return ""
}
func (c *CDP) sourceEvent(kind string, data map[string]any, links []evidence.Link, raw []byte, err error) {
	if err != nil {
		data["missing_reason"] = err.Error()
		raw = nil
	} else if len(raw) > 1<<20 || !utf8.Valid(raw) {
		data["missing_reason"] = "source exceeds 1 MiB or is not UTF-8"
		raw = nil
	} else {
		data["bytes"] = len(raw)
		data["sha256"] = digest(raw)
		data["content_policy"] = "protected original; explicit artifact retrieval required"
	}
	if data["missing_reason"] != nil {
		c.mu.Lock()
		c.coverage.Missing["source unavailable"]++
		c.mu.Unlock()
	}
	c.append(evidence.Event{Kind: kind, Links: links, Data: data}, raw)
}
func (c *CDP) readScript(params map[string]any, links []evidence.Link) {
	id := str(params, "scriptId")
	data := map[string]any{"script_id": id, "url": params["url"], "mime_type": "text/javascript", "relationship": "CDP scriptId from scriptParsed"}
	if num(params, "length") > 1<<20 {
		c.sourceEvent("Debugger.source", data, links, nil, errors.New("script length exceeds 1 MiB"))
		return
	}
	if reason := c.sourceBudget("script:" + id); reason != "" {
		if reason == "duplicate" {
			return
		}
		c.sourceEvent("Debugger.source", data, links, nil, errors.New(reason))
		return
	}
	c.extract("Debugger.source", data, func(ctx context.Context) {
		raw, err := c.call(ctx, "Debugger.getScriptSource", map[string]any{"scriptId": id})
		var result struct {
			Source string `json:"scriptSource"`
		}
		if err == nil {
			err = json.Unmarshal(raw, &result)
		}
		c.sourceEvent("Debugger.source", data, links, []byte(result.Source), err)
	})
}
func (c *CDP) readResourceTree(links []evidence.Link) {
	c.extract("Page.resources", map[string]any{}, func(ctx context.Context) {
		raw, err := c.call(ctx, "Page.getResourceTree", map[string]any{})
		if err != nil {
			c.append(evidence.Event{Kind: "Page.resources", Links: links, Data: map[string]any{"missing_reason": err.Error()}}, nil)
			return
		}
		var result struct {
			Tree map[string]any `json:"frameTree"`
		}
		if json.Unmarshal(raw, &result) != nil {
			return
		}
		var visit func(map[string]any)
		visit = func(tree map[string]any) {
			frame := obj(tree, "frame")
			fid := str(frame, "id")
			loader := str(frame, "loaderId")
			resources, _ := tree["resources"].([]any)
			resources = append(resources, map[string]any{"url": frame["url"], "mimeType": frame["mimeType"], "type": "Document"})
			for _, v := range resources {
				r, ok := v.(map[string]any)
				if !ok {
					continue
				}
				resourceURL := str(r, "url")
				mime := str(r, "mimeType")
				data := map[string]any{"frame_id": fid, "loader_id": loader, "url": resourceURL, "mime_type": mime, "resource_type": r["type"]}
				c.append(evidence.Event{Kind: "Page.resourceAvailable", Links: links, Data: data}, nil)
				if !c.allowedResource(resourceURL) || !(strings.HasPrefix(mime, "text/") || mime == "application/javascript") {
					continue
				}
				if reason := c.sourceBudget("resource:" + loader + ":" + fid + ":" + resourceURL); reason != "" {
					if reason != "duplicate" {
						c.sourceEvent("Page.resource", data, links, nil, errors.New(reason))
					}
					continue
				}
				c.extract("Page.resource", data, func(ctx context.Context) {
					raw, err := c.call(ctx, "Page.getResourceContent", map[string]any{"frameId": fid, "url": resourceURL})
					var result struct {
						Content string `json:"content"`
						Base64  bool   `json:"base64Encoded"`
					}
					if err == nil {
						err = json.Unmarshal(raw, &result)
					}
					body := []byte(result.Content)
					if err == nil && result.Base64 {
						body, err = base64.StdEncoding.DecodeString(result.Content)
					}
					c.sourceEvent("Page.resource", data, links, body, err)
				})
			}
			children, _ := tree["childFrames"].([]any)
			for _, child := range children {
				if child, ok := child.(map[string]any); ok {
					visit(child)
				}
			}
		}
		visit(result.Tree)
	})
}
