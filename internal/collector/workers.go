package collector

import (
	"context"
	"encoding/json"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

const maxWorkerDepth = 4

func workerAutoAttach(enabled bool) map[string]any {
	return map[string]any{"autoAttach": enabled, "waitForDebuggerOnStart": false, "flatten": true, "filter": []any{map[string]any{"type": "worker", "exclude": false}, map[string]any{"exclude": true}}}
}

// Called by the owned page's single reader. Flattened session envelopes attest
// which already-admitted target announced a child. parent always means the
// transport root; attachmentParentSession records the separate target lineage.
func (c *CDP) observeTarget(p packet) {
	if !c.enabled("cdp-workers") || c.parent != nil {
		return
	}
	session := str(p.Params, "sessionId")
	if session == "" {
		return
	}
	if p.Method == "Target.detachedFromTarget" {
		c.detachWorker(session, p.SessionID)
		return
	}

	info := obj(p.Params, "targetInfo")
	target, kind, targetURL := str(info, "targetId"), str(info, "type"), str(info, "url")
	c.mu.Lock()
	if c.stopping {
		c.coverage.Missing["target attachment after admission closed"]++
		c.mu.Unlock()
		return
	}
	if c.children[session] != nil {
		c.mu.Unlock()
		return
	}
	attachmentParent := c
	reason := ""
	if p.SessionID != "" {
		attachmentParent = c.children[p.SessionID]
	}
	switch {
	case attachmentParent == nil:
		reason = "attachment parent session is not observed"
	case target == "" || kind != "worker":
		reason = "target is not a dedicated worker"
	case attachmentParent.workerDepth >= maxWorkerDepth:
		reason = "four-level worker attachment depth reached"
	case !c.allowedResource(targetURL):
		reason = "worker script origin is not configured (blob/data workers excluded)"
	case len(c.children) >= 16:
		reason = "16-worker-session capture budget reached"
	}
	if attachmentParent != nil && attachmentParent != c {
		attachmentParent.mu.Lock()
		if attachmentParent.stopping || attachmentParent.workerState == "detached" || attachmentParent.workerState == "parent_detached" {
			reason = "attachment parent is no longer observed"
		}
		attachmentParent.mu.Unlock()
	}
	if reason != "" {
		c.coverage.Missing[reason]++
		c.mu.Unlock()
		c.append(evidence.Event{Kind: "Target.omitted", Data: map[string]any{"target_id": target, "target_type": kind, "url": targetURL, "missing_reason": reason, "announcing_session_id": p.SessionID}}, nil)
		return
	}
	child := &CDP{parent: c, attachmentParentTarget: attachmentParent.TargetID, attachmentParentSession: p.SessionID, workerDepth: attachmentParent.workerDepth + 1, conn: c.conn, sessionID: session, TargetID: target, TargetType: kind, Scope: c.Scope, Store: c.Store, Origins: c.Origins, workerState: "enabling"}
	for _, module := range c.Modules {
		if module != "cdp-workers" {
			child.Modules = append(child.Modules, module)
		}
	}
	child.initialize()
	c.children[session] = child
	c.childStarts.Add(1)
	c.mu.Unlock()
	raw, _ := json.Marshal(p)
	child.append(evidence.Event{Kind: "Target.attachedToTarget", Data: map[string]any{"url": targetURL, "parent_target_id": child.attachmentParentTarget, "parent_session_id": child.attachmentParentSession, "depth": child.workerDepth, "relationship": "CDP related-target attachment on the recorded parent session; no renderer/helper PID attestation", "waiting_for_debugger": p.Params["waitingForDebugger"]}}, raw)
	go func() {
		defer c.childStarts.Done()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		err := child.enableDomains(ctx)
		var attachErr error
		if err == nil {
			_, attachErr = child.call(ctx, "Target.setAutoAttach", workerAutoAttach(true))
			child.mu.Lock()
			if attachErr != nil {
				child.coverage.Missing["nested worker attachment unavailable"]++
				child.coverage.Modules["cdp-workers"] = "unavailable"
			} else {
				child.coverage.Modules["cdp-workers"] = "enabled"
			}
			child.mu.Unlock()
		}
		child.mu.Lock()
		if err != nil {
			child.coverage.Missing["worker domain setup failed"]++
			if child.workerState != "detached" && child.workerState != "parent_detached" {
				child.workerState = "setup_failed"
			}
		} else if child.workerState != "detached" && child.workerState != "parent_detached" {
			child.workerState = "observing"
		}
		state := child.workerState
		child.mu.Unlock()
		data := map[string]any{"state": state, "depth": child.workerDepth, "parent_target_id": child.attachmentParentTarget, "startup_gap": "Worker is never paused; events before domains enable may be absent"}
		if err != nil {
			data["missing_reason"] = err.Error()
		}
		if attachErr != nil {
			data["nested_attachment_error"] = attachErr.Error()
		}
		child.append(evidence.Event{Kind: "Target.observerReady", Data: data}, nil)
	}()
}

// Close descendants when their ancestor attachment ends, even if Chrome omits
// individual descendant detach events. These derived closures are not emitted
// as observed protocol detach events.
func (c *CDP) detachWorker(session, announcing string) {
	c.mu.Lock()
	child := c.children[session]
	if child == nil {
		c.mu.Unlock()
		return
	}
	if child.attachmentParentSession != announcing {
		c.coverage.Missing["detach from non-parent session"]++
		c.mu.Unlock()
		return
	}
	closing := []*CDP{child}
	known := map[string]bool{session: true}
	for depth := child.workerDepth + 1; depth <= maxWorkerDepth; depth++ {
		for id, next := range c.children {
			if next.workerDepth == depth && known[next.attachmentParentSession] {
				closing = append(closing, next)
				known[id] = true
			}
		}
	}
	c.mu.Unlock()
	for _, target := range closing {
		target.eventMu.Lock()
		target.mu.Lock()
		stopped := target.stopping
		previous := target.workerState
		already := previous == "detached" || previous == "parent_detached"
		state, kind := "detached", "Target.detachedFromTarget"
		basis := "CDP related target attachment ended; outstanding extraction may be unavailable"
		if target != child {
			state = "parent_detached"
			kind = "Target.observerClosed"
			basis = "ancestor attachment ended; descendant observation closed without an individual detach event"
		}
		if previous != "detached" {
			target.workerState = state
		}
		target.mu.Unlock()
		target.detachOnce.Do(func() { close(target.done) })
		if !stopped && (!already || target == child && previous == "parent_detached") {
			target.append(evidence.Event{Kind: kind, Data: map[string]any{"relationship": basis, "ancestor_session_id": session, "parent_session_id": target.attachmentParentSession}}, nil)
		}
		target.eventMu.Unlock()
	}
}
