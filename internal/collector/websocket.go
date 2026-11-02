package collector

import (
	"encoding/json"
	"net/url"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

const (
	maxWebsocketConnections = 32
	maxWebsocketEvents      = 4096
	maxWebsocketEventBytes  = 1 << 20
	maxWebsocketBytes       = 8 << 20
)

type websocketObservation struct {
	url    string
	closed bool
	frames uint64
}

// Browser origin declarations cover the corresponding ws/wss scheme and exact
// authority. This is observation scope, not browser network containment.
func (c *CDP) allowedWebsocket(value string) bool {
	if len(value) > 2048 {
		return false
	}
	u, err := url.Parse(value)
	if err != nil || u.User != nil || u.Host == "" {
		return false
	}
	switch u.Scheme {
	case "ws":
		u.Scheme = "http"
	case "wss":
		u.Scheme = "https"
	default:
		return false
	}
	return c.allowedResource(u.String())
}
func (c *CDP) protocolMissing(reason string) {
	c.mu.Lock()
	c.coverage.Missing[reason]++
	c.mu.Unlock()
}

// The target event lock serializes lifecycle and frame numbering. Only budgets
// are shared across targets. Frame order is protocol observation order, not a
// reconstructed application transaction or causal link to a UI action.
func (c *CDP) observeWebsocket(p packet) {
	switch p.Method {
	case "Network.webSocketCreated", "Network.webSocketWillSendHandshakeRequest", "Network.webSocketHandshakeResponseReceived", "Network.webSocketFrameSent", "Network.webSocketFrameReceived", "Network.webSocketFrameError", "Network.webSocketClosed":
	default:
		return
	}
	rid := str(p.Params, "requestId")
	if rid == "" || len(rid) > 256 {
		c.protocolMissing("websocket request identity absent or oversized")
		return
	}
	budget := c.captureBudget()
	if c.websockets == nil {
		c.websockets = map[string]*websocketObservation{}
	}
	connection := c.websockets[rid]
	if p.Method == "Network.webSocketCreated" {
		if connection != nil {
			c.protocolMissing("duplicate websocket identity")
			return
		}
		targetURL := str(p.Params, "url")
		if !c.allowedWebsocket(targetURL) {
			c.protocolMissing("websocket origin not configured")
			return
		}
		budget.mu.Lock()
		full := budget.websocketConnections >= maxWebsocketConnections
		if !full {
			budget.websocketConnections++
		}
		budget.mu.Unlock()
		if full {
			c.protocolMissing("32-websocket connection budget reached")
			return
		}
		connection = &websocketObservation{url: targetURL}
		c.websockets[rid] = connection
	}
	if connection == nil {
		c.protocolMissing("websocket event without admitted creation")
		return
	}
	if connection.closed {
		c.protocolMissing("websocket event after close")
		return
	}
	if p.Method == "Network.webSocketClosed" {
		connection.closed = true
	}
	frame := p.Method == "Network.webSocketFrameSent" || p.Method == "Network.webSocketFrameReceived"
	if frame {
		connection.frames++
	}
	budget.mu.Lock()
	full := budget.websocketEvents >= maxWebsocketEvents
	if !full {
		budget.websocketEvents++
	}
	budget.mu.Unlock()
	if full {
		c.protocolMissing("4096-websocket event budget reached")
		return
	}

	clock := evidence.Clock{Source: "host-receive", Normalized: time.Now().UTC(), Basis: "receive-time only; source clock absent", UncertaintyMS: -1}
	c.mu.Lock()
	if p.Method == "Network.webSocketWillSendHandshakeRequest" {
		if wall, mono := num(p.Params, "wallTime"), num(p.Params, "timestamp"); wall > 0 && mono > 0 {
			c.offset = wall - mono
		}
	}
	offset := c.offset
	c.mu.Unlock()
	if ts := num(p.Params, "timestamp"); ts > 0 {
		clock.Source, clock.Value, clock.Unit = "cdp-monotonic", ts, "seconds"
		clock.Basis = "unaligned source clock; normalized is receive-time"
		if offset != 0 {
			clock.Normalized = time.Unix(0, int64((ts+offset)*1e9))
			clock.Basis = "CDP paired wall/monotonic timestamp; uncertainty not measured"
		}
	}
	data := map[string]any{"url": connection.url, "protocol_event": p.Method, "relationship": "same observed WebSocket request identity within this target/session; no message request/reply inference"}
	raw, _ := json.Marshal(p)
	reason := ""
	budget.mu.Lock()
	if len(raw) > maxWebsocketEventBytes {
		reason = "websocket event exceeds 1 MiB"
	} else if budget.websocketBytes+len(raw) > maxWebsocketBytes {
		reason = "8 MiB websocket artifact budget reached"
	} else {
		budget.websocketBytes += len(raw)
	}
	budget.mu.Unlock()
	if reason != "" {
		raw = nil
		data["missing_reason"] = reason
		c.protocolMissing(reason)
	} else {
		data["sha256"] = digest(raw)
		data["bytes"] = len(raw)
	}
	switch p.Method {
	case "Network.webSocketCreated":
		if raw != nil {
			data["initiator"] = p.Params["initiator"]
		}
	case "Network.webSocketWillSendHandshakeRequest":
		data["headers_policy"] = "handshake headers retained only in protected original"
	case "Network.webSocketHandshakeResponseReceived":
		data["status"] = obj(p.Params, "response")["status"]
		data["headers_policy"] = "handshake headers retained only in protected original"
	case "Network.webSocketFrameError":
		data["error_bytes"] = len(str(p.Params, "errorMessage"))
		data["error_policy"] = "free text retained only in protected original when within budget"
	}
	if frame {
		response := obj(p.Params, "response")
		payload := str(response, "payloadData")
		opcode := num(response, "opcode")
		data["opcode"], data["mask"], data["frame_index"] = opcode, response["mask"], connection.frames
		data["payload_encoded_bytes"] = len(payload)
		data["payload_encoding"] = "base64"
		if opcode == 1 {
			data["payload_encoding"] = "utf-8"
		}
		data["payload_policy"] = "JSON object/array redacted; scalar text and binary protected; no message reassembly"
		if raw != nil {
			var value any
			if opcode == 1 && json.Unmarshal([]byte(payload), &value) == nil {
				switch value.(type) {
				case map[string]any, []any:
					data["payload_json"] = evidence.Redact(value)
				}
			}
		}
	}
	c.append(evidence.Event{Kind: p.Method, RequestID: rid, Clock: clock, Links: c.actionLinks(), Data: data}, raw)
}
