package collector

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

type eventSourceObservation struct {
	url           string
	ready, closed bool
	redirected    bool
	messages      uint64
	offset        float64
}

// Called under the target event lock. Request identities are local to each CDP
// target/session; resource limits are shared with its descendants. Neither an
// SSE event ID nor timing proximity proves a causal application relationship.
func (c *CDP) observeEventSource(p packet) {
	switch p.Method {
	case "Network.requestWillBeSent", "Network.responseReceived", "Network.loadingFinished", "Network.loadingFailed", "Network.eventSourceMessageReceived":
	default:
		return
	}
	rid := str(p.Params, "requestId")
	if rid == "" || len(rid) > 256 {
		c.protocolMissing("eventsource request identity absent or oversized")
		return
	}
	if c.eventSources == nil {
		c.eventSources = map[string]*eventSourceObservation{}
	}
	stream := c.eventSources[rid]
	kind := p.Method
	budget := c.captureBudget()
	if p.Method == "Network.requestWillBeSent" {
		linkedRedirect := stream != nil && !stream.closed && str(obj(p.Params, "redirectResponse"), "url") == stream.url
		// A redirect reuses the request ID. Invalidate previous authority before
		// considering the next URL, including redirects outside the configured origin.
		if stream != nil {
			stream.closed = true
			stream.ready = false
		}
		if str(p.Params, "type") != "EventSource" && !linkedRedirect {
			if stream != nil {
				c.protocolMissing("eventsource request identity reused without redirect")
			}
			return
		}
		u := str(obj(p.Params, "request"), "url")
		if len(u) > 2048 || !c.allowedResource(u) {
			c.protocolMissing("eventsource request origin not configured")
			return
		}
		budget.mu.Lock()
		full := budget.eventsourceRequests >= 32
		if !full {
			budget.eventsourceRequests++
		}
		budget.mu.Unlock()
		if full {
			c.protocolMissing("32-eventsource request budget reached")
			return
		}
		stream = &eventSourceObservation{url: u, redirected: linkedRedirect}
		if wall, mono := num(p.Params, "wallTime"), num(p.Params, "timestamp"); wall > 0 && mono > 0 {
			stream.offset = wall - mono
		}
		c.eventSources[rid] = stream
		kind = "EventSource.requestObserved"
	}
	if stream == nil {
		if p.Method == "Network.eventSourceMessageReceived" {
			c.protocolMissing("eventsource message without admitted request")
		}
		return
	}
	if stream.closed {
		if p.Method == "Network.eventSourceMessageReceived" {
			c.protocolMissing("eventsource message after close or rejected redirect")
		}
		return
	}
	data := map[string]any{"url": stream.url, "protocol_event": p.Method, "relationship": "same observed HTTP request within this target/session; no application causality or reconnect continuity inferred"}
	switch p.Method {
	case "Network.responseReceived":
		r := obj(p.Params, "response")
		resourceType := str(p.Params, "type")
		// Chromium labels the continued request and response Other after an
		// EventSource redirect. Accept only the recorded exact-URL redirect chain.
		stream.ready = (resourceType == "EventSource" || stream.redirected && resourceType == "Other") && str(r, "url") == stream.url && num(r, "status") == 200 && strings.EqualFold(strings.TrimSpace(strings.Split(str(r, "mimeType"), ";")[0]), "text/event-stream")
		if !stream.ready {
			stream.closed = true
			c.protocolMissing("eventsource response rejected")
		}
		data["accepted"] = stream.ready
		data["status"] = r["status"]
		data["headers_policy"] = "protected original only"
		kind = "EventSource.responseObserved"
	case "Network.eventSourceMessageReceived":
		if !stream.ready {
			c.protocolMissing("eventsource message before accepted response")
			return
		}
		stream.messages++
		data["message_index"] = stream.messages
		data["event_name_bytes"] = len(str(p.Params, "eventName"))
		data["event_id_bytes"] = len(str(p.Params, "eventId"))
		data["payload_bytes"] = len(str(p.Params, "data"))
		data["payload_policy"] = "structured JSON key-redacted; scalar/free text, event name and event ID protected"
	case "Network.loadingFinished", "Network.loadingFailed":
		stream.closed = true
		kind = "EventSource.streamClosed"
		data["observed_messages"] = stream.messages
		data["termination"] = p.Method
		data["canceled"] = p.Params["canceled"]
	}
	// Lifecycle state is updated even when event/artifact budgets are exhausted.
	budget.mu.Lock()
	full := budget.eventsourceEvents >= 4096
	if !full {
		budget.eventsourceEvents++
	}
	budget.mu.Unlock()
	if full {
		c.protocolMissing("4096-eventsource record budget reached")
		return
	}
	raw, _ := json.Marshal(p)
	reason := ""
	budget.mu.Lock()
	if len(raw) > 1<<20 {
		reason = "eventsource record exceeds 1 MiB"
	} else if budget.eventsourceBytes+len(raw) > 8<<20 {
		reason = "8 MiB eventsource artifact budget reached"
	} else {
		budget.eventsourceBytes += len(raw)
	}
	budget.mu.Unlock()
	if reason != "" {
		raw = nil
		data["missing_reason"] = reason
		c.protocolMissing(reason)
	} else {
		data["bytes"] = len(raw)
		data["sha256"] = digest(raw)
		if p.Method == "Network.eventSourceMessageReceived" {
			var value any
			if json.Unmarshal([]byte(str(p.Params, "data")), &value) == nil {
				switch value.(type) {
				case map[string]any, []any:
					data["payload_json"] = evidence.Redact(value)
				}
			}
		}
	}
	clock := evidence.Clock{Source: "host-receive", Normalized: time.Now().UTC(), Basis: "source clock absent", UncertaintyMS: -1}
	if ts := num(p.Params, "timestamp"); ts > 0 {
		clock.Source = "cdp-monotonic"
		clock.Value = ts
		clock.Unit = "seconds"
		clock.Basis = "unaligned source clock; normalized is receive-time"
		if stream.offset != 0 {
			clock.Normalized = time.Unix(0, int64((ts+stream.offset)*1e9))
			clock.Basis = "same request paired wall/monotonic timestamp; uncertainty not measured"
		}
	}
	c.append(evidence.Event{Kind: kind, RequestID: rid, Clock: clock, Links: c.actionLinks(), Data: data}, raw)
}
