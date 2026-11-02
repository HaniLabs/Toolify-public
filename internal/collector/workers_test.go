package collector

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/gorilla/websocket"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

func workerServer(t *testing.T, handle func(packet, func(packet))) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		var mu sync.Mutex
		send := func(p packet) { mu.Lock(); defer mu.Unlock(); _ = ws.WriteJSON(p) }
		for {
			var p packet
			if ws.ReadJSON(&p) != nil {
				return
			}
			if p.Method == "Target.getTargetInfo" {
				reply(p, send, map[string]any{"targetInfo": map[string]any{"targetId": "page", "type": "page"}})
				continue
			}
			handle(p, send)
		}
	}))
}
func reply(p packet, send func(packet), result any) {
	raw, _ := json.Marshal(result)
	send(packet{ID: p.ID, SessionID: p.SessionID, Result: raw})
}
func attached(session, target, kind, url string) packet {
	return packet{Method: "Target.attachedToTarget", Params: map[string]any{"sessionId": session, "waitingForDebugger": false, "targetInfo": map[string]any{"targetId": target, "type": kind, "url": url}}}
}
func sendRequest(send func(packet), session string) {
	send(packet{SessionID: session, Method: "Network.requestWillBeSent", Params: map[string]any{"requestId": "same-id", "timestamp": 10.0, "wallTime": 1000.0, "type": "Fetch", "request": map[string]any{"url": "http://fixture/data", "method": "GET"}}})
	send(packet{SessionID: session, Method: "Network.loadingFinished", Params: map[string]any{"requestId": "same-id", "timestamp": 10.1}})
}
func workerObserver(t *testing.T, server *httptest.Server) *CDP {
	t.Helper()
	store, err := evidence.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	c := &CDP{Modules: []string{"cdp-network", "cdp-workers"}, Origins: []string{"http://fixture"}, TargetID: "page", TargetType: "page", Endpoint: "ws" + strings.TrimPrefix(server.URL, "http"), Scope: Scope{RunID: "run", AccountID: "a", EnvironmentID: "env", ProcessID: 42}, Store: store}
	c.BeginAction("action")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err = c.Start(ctx); err != nil {
		t.Fatal(err)
	}
	return c
}
func TestWorkerSessionsSeparateRequestsAndFlushBodies(t *testing.T) {
	bodies := make(chan string, 2)
	server := workerServer(t, func(p packet, send func(packet)) {
		switch p.Method {
		case "Target.detachFromTarget":
			t.Error("detaching an excluded target while auto-attach remains enabled can cause a reattach loop")
			reply(p, send, map[string]any{})
		case "Target.setAutoAttach":
			if p.Params["autoAttach"] == true && p.SessionID == "" {
				if p.Params["waitForDebuggerOnStart"] != false || p.Params["flatten"] != true {
					t.Error("unsafe attachment configuration")
				}
				send(attached("child", "worker", "worker", "http://fixture/worker.js"))
				send(attached("child", "worker", "worker", "http://fixture/worker.js")) // duplicate is inert
				send(attached("shared", "shared", "shared_worker", "http://fixture/shared.js"))
				send(attached("outside", "outside", "worker", "http://outside/worker.js"))
			} else if p.Params["autoAttach"] == false {
				send(packet{Method: "Target.detachedFromTarget", Params: map[string]any{"sessionId": "child"}})
			}
			reply(p, send, map[string]any{})
		case "Network.enable":
			reply(p, send, map[string]any{})
			sendRequest(send, p.SessionID)
		case "Network.getResponseBody":
			bodies <- p.SessionID
			go func() {
				time.Sleep(40 * time.Millisecond)
				wrong := p
				wrong.SessionID = "wrong"
				reply(wrong, send, map[string]any{"body": `{"value":"wrong-session"}`})
				reply(p, send, map[string]any{"body": fmt.Sprintf(`{"worker_label":%q,"token":"secret"}`, p.SessionID)})
			}()
		default:
			reply(p, send, map[string]any{})
		}
	})
	defer server.Close()
	c := workerObserver(t, server)
	for i := 0; i < 2; i++ {
		select {
		case <-bodies:
		case <-time.After(3 * time.Second):
			t.Fatal("body not requested")
		}
	}
	coverage, err := c.Stop()
	if err != nil {
		t.Fatal(err)
	}
	if len(coverage.Targets) != 1 || coverage.Targets[0].Modules["cdp-network"] != "enabled" || coverage.Targets[0].Dropped != 0 {
		t.Fatalf("%+v", coverage)
	}
	rows := evidenceRows(t, c.Store, "a", evidence.Query{Kind: "Network.body"})
	if len(rows) != 2 {
		t.Fatalf("body count %d", len(rows))
	}
	for _, row := range rows {
		body := row.Data["body"].(map[string]any)
		if body["worker_label"] != row.SessionID || row.RequestID != "same-id" || len(row.Links) != 1 {
			t.Fatalf("mixed target evidence: %+v", row)
		}
		raw, _ := json.Marshal(row)
		if strings.Contains(string(raw), "secret") || strings.Contains(string(raw), "wrong-session") {
			t.Fatal("redaction/session isolation failed")
		}
	}
	worker := evidenceRows(t, c.Store, "a", evidence.Query{TargetID: "worker", SessionID: "child", Kind: "Network.body"})
	if len(worker) != 1 || worker[0].TargetType != "worker" {
		t.Fatal("target query failed", worker)
	}
	if len(evidenceRows(t, c.Store, "other", evidence.Query{TargetID: "worker"})) != 0 {
		t.Fatal("account isolation failed")
	}
	if coverage.Missing["target is not a dedicated worker"] != 1 || coverage.Missing["worker script origin is not configured (blob/data workers excluded)"] != 1 {
		t.Fatal("omissions lost", coverage)
	}
	// Stop is idempotent and cannot double count worker events.
	again, _ := c.Stop()
	if again.Events != coverage.Events {
		t.Fatal("repeat stop double counted")
	}
}
func TestWorkerCaptureBudget(t *testing.T) {
	server := workerServer(t, func(p packet, send func(packet)) {
		if p.Method == "Target.setAutoAttach" && p.Params["autoAttach"] == true && p.SessionID == "" {
			for i := 0; i < 17; i++ {
				send(attached(fmt.Sprint(i), fmt.Sprint(i), "worker", "http://fixture/worker.js"))
			}
		}
		reply(p, send, map[string]any{})
	})
	defer server.Close()
	c := workerObserver(t, server)
	coverage, err := c.Stop()
	if err != nil {
		t.Fatal(err)
	}
	if len(coverage.Targets) != 16 || coverage.Missing["16-worker-session capture budget reached"] != 1 {
		t.Fatalf("unbounded workers: %+v", coverage)
	}
}
func TestWorkerDetachAndSetupFailureAreExplicit(t *testing.T) {
	for _, failure := range []string{"detach", "setup"} {
		t.Run(failure, func(t *testing.T) {
			observed := make(chan struct{})
			var once sync.Once
			server := workerServer(t, func(p packet, send func(packet)) {
				if p.Method == "Target.setAutoAttach" && p.Params["autoAttach"] == true && p.SessionID == "" {
					send(attached("child", "worker", "worker", "http://fixture/worker.js"))
				}
				if p.SessionID == "child" && p.Method == "Network.enable" {
					if failure == "setup" {
						send(packet{ID: p.ID, SessionID: p.SessionID, Error: map[string]any{"message": "domain unavailable"}})
						once.Do(func() { close(observed) })
						return
					}
					reply(p, send, map[string]any{})
					sendRequest(send, p.SessionID)
					return
				}
				if p.SessionID == "child" && p.Method == "Network.getResponseBody" {
					send(packet{Method: "Target.detachedFromTarget", Params: map[string]any{"sessionId": "child"}})
					once.Do(func() { close(observed) })
					return
				}
				reply(p, send, map[string]any{})
			})
			defer server.Close()
			c := workerObserver(t, server)
			select {
			case <-observed:
			case <-time.After(3 * time.Second):
				t.Fatal("missing failure trigger")
			}
			coverage, err := c.Stop()
			if err != nil {
				t.Fatal(err)
			}
			if failure == "setup" {
				if coverage.Targets[0].State != "setup_failed" || coverage.Missing["worker domain setup failed"] != 1 {
					t.Fatal(coverage)
				}
			} else {
				if coverage.Targets[0].State != "detached" || coverage.Missing["response body unavailable"] != 1 {
					t.Fatal(coverage)
				}
				rows := evidenceRows(t, c.Store, "a", evidence.Query{Kind: "Network.body", TargetID: "worker"})
				if len(rows) != 1 || rows[0].Data["missing_reason"] == nil {
					t.Fatal("lost failure evidence", rows)
				}
			}
		})
	}
}

func TestWorkerExtractionAndSourceBudgetsAreCaptureWide(t *testing.T) {
	store, _ := evidence.New(t.TempDir())
	root := &CDP{Store: store, Scope: Scope{AccountID: "a", RunID: "run", EnvironmentID: "env"}, coverage: evidence.Coverage{Missing: map[string]uint64{}}}
	budget := root.captureBudget()
	child := &CDP{parent: root, sessionID: "child", budget: budget, Store: store, Scope: root.Scope, queue: make(chan func(context.Context), 1), coverage: evidence.Coverage{Missing: map[string]uint64{}}}
	for i := 0; i < 127; i++ {
		if root.sourceBudget(fmt.Sprint(i)) != "" {
			t.Fatal("premature source cap")
		}
	}
	if child.sourceBudget("0") != "" {
		t.Fatal("worker script ID collided with page")
	}
	if child.sourceBudget("new") != "128-source budget reached" || root.sourceBudget("new") != "128-source budget reached" {
		t.Fatal("worker expanded capture budget")
	}
	budget.extractions = 4096
	child.extract("Network.body", map[string]any{}, func(context.Context) { t.Error("global extraction cap bypass") })
	if child.coverage.Missing["per-run extraction limit reached"] != 1 {
		t.Fatal("capture budget not shared")
	}
}

func TestNestedWorkersUseParentEnvelopeAndGlobalDepthBudget(t *testing.T) {
	done := make(chan struct{})
	var once sync.Once
	server := workerServer(t, func(p packet, send func(packet)) {
		if p.Method == "Target.setAutoAttach" && p.Params["autoAttach"] == true {
			if p.Params["waitForDebuggerOnStart"] != false {
				t.Error("paused worker")
			}
			depth := 0
			if p.SessionID != "" {
				fmt.Sscanf(p.SessionID, "depth-%d", &depth)
			}
			next := attached(fmt.Sprintf("depth-%d", depth+1), fmt.Sprintf("target-%d", depth+1), "worker", "http://fixture/worker.js")
			next.SessionID = p.SessionID
			send(next)
			if depth == maxWorkerDepth {
				once.Do(func() { close(done) })
			}
		}
		if p.Method == "Network.enable" {
			reply(p, send, map[string]any{})
			sendRequest(send, p.SessionID)
			return
		}
		if p.Method == "Network.getResponseBody" {
			reply(p, send, map[string]any{"body": fmt.Sprintf(`{"observed_worker":%q}`, p.SessionID)})
			return
		}
		reply(p, send, map[string]any{})
	})
	defer server.Close()
	c := workerObserver(t, server)
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("nested setup missing")
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		c.mu.Lock()
		seen := c.coverage.Missing["four-level worker attachment depth reached"]
		c.mu.Unlock()
		if seen > 0 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	coverage, err := c.Stop()
	if err != nil {
		t.Fatal(err)
	}
	if len(coverage.Targets) != 4 || coverage.Missing["four-level worker attachment depth reached"] != 1 {
		t.Fatal("depth budget", coverage)
	}
	for _, target := range coverage.Targets {
		if target.Depth < 1 || target.Depth > 4 {
			t.Fatal("invalid lineage", target)
		}
		if target.Depth > 1 && (target.ParentSessionID != fmt.Sprintf("depth-%d", target.Depth-1) || target.ParentTargetID != fmt.Sprintf("target-%d", target.Depth-1)) {
			t.Fatal("parent envelope lost", target)
		}
	}
	rows := evidenceRows(t, c.Store, "a", evidence.Query{Kind: "Network.body", Limit: 100})
	if len(rows) != 5 {
		t.Fatal("nested bodies not drained", len(rows))
	}
	for _, row := range rows {
		if row.Data["body"].(map[string]any)["observed_worker"] != row.SessionID {
			t.Fatal("cross-session extraction", row)
		}
	}
}

func TestNestedParentDetachClosesDescendantsAndRejectsUnknownParent(t *testing.T) {
	ready := make(chan struct{})
	var once sync.Once
	server := workerServer(t, func(p packet, send func(packet)) {
		if p.Method == "Target.setAutoAttach" && p.Params["autoAttach"] == true {
			switch p.SessionID {
			case "":
				send(attached("parent", "parent-target", "worker", "http://fixture/parent.js"))
			case "parent":
				child := attached("child", "child-target", "worker", "http://fixture/child.js")
				child.SessionID = "parent"
				send(child)
			case "child":
				unknown := attached("foreign", "foreign-target", "worker", "http://fixture/child.js")
				unknown.SessionID = "unobserved"
				send(unknown)
				// A wrong announcing session cannot sever another target's observation.
				send(packet{SessionID: "child", Method: "Target.detachedFromTarget", Params: map[string]any{"sessionId": "parent"}})
				send(packet{Method: "Target.detachedFromTarget", Params: map[string]any{"sessionId": "parent"}})
				sendRequest(send, "child")
				once.Do(func() { close(ready) })
			}
		}
		reply(p, send, map[string]any{})
	})
	defer server.Close()
	c := workerObserver(t, server)
	select {
	case <-ready:
	case <-time.After(3 * time.Second):
		t.Fatal("nested detach missing")
	}
	// The reader must consume the queued events before checking stop boundaries.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		c.mu.Lock()
		child := c.children["child"]
		c.mu.Unlock()
		if child != nil {
			child.mu.Lock()
			count := child.coverage.Missing["events after target detach"]
			child.mu.Unlock()
			if count >= 2 {
				break
			}
		}
		time.Sleep(time.Millisecond)
	}
	coverage, err := c.Stop()
	if err != nil {
		t.Fatal(err)
	}
	if len(coverage.Targets) != 2 || coverage.Missing["attachment parent session is not observed"] != 1 || coverage.Missing["detach from non-parent session"] != 1 || coverage.Missing["events after target detach"] < 2 {
		t.Fatal(coverage)
	}
	if len(evidenceRows(t, c.Store, "a", evidence.Query{Kind: "Network.requestWillBeSent", TargetID: "child-target"})) != 0 {
		t.Fatal("detached descendant resumed observation")
	}
	closed := evidenceRows(t, c.Store, "a", evidence.Query{Kind: "Target.observerClosed", TargetID: "child-target"})
	if len(closed) != 1 {
		t.Fatal("derived closure missing", closed)
	}
	for _, target := range coverage.Targets {
		if target.TargetID == "child-target" && target.State != "parent_detached" {
			t.Fatal("derived state not preserved", target)
		}
	}
}

func TestNestedAttachmentFailureRetainsObservedWorkerDomains(t *testing.T) {
	ready := make(chan struct{})
	var once sync.Once
	server := workerServer(t, func(p packet, send func(packet)) {
		if p.Method == "Target.setAutoAttach" && p.Params["autoAttach"] == true {
			if p.SessionID == "" {
				send(attached("child", "worker", "worker", "http://fixture/worker.js"))
			} else {
				send(packet{ID: p.ID, SessionID: p.SessionID, Error: map[string]any{"message": "nested auto-attach unavailable"}})
				once.Do(func() { close(ready) })
				return
			}
		}
		reply(p, send, map[string]any{})
	})
	defer server.Close()
	c := workerObserver(t, server)
	select {
	case <-ready:
	case <-time.After(time.Second):
		t.Fatal("missing nested error")
	}
	coverage, err := c.Stop()
	if err != nil {
		t.Fatal(err)
	}
	if len(coverage.Targets) != 1 || coverage.Targets[0].Modules["cdp-workers"] != "unavailable" || coverage.Targets[0].Modules["cdp-network"] != "enabled" || coverage.Missing["nested worker attachment unavailable"] != 1 {
		t.Fatal(coverage)
	}
	rows := evidenceRows(t, c.Store, "a", evidence.Query{Kind: "Target.observerReady"})
	if len(rows) != 1 || rows[0].Data["nested_attachment_error"] == nil {
		t.Fatal("partial coverage not recorded", rows)
	}
}

func TestActualNestedDetachIsPreservedAfterDerivedClosure(t *testing.T) {
	ready := make(chan struct{})
	var once sync.Once
	server := workerServer(t, func(p packet, send func(packet)) {
		if p.Method == "Target.setAutoAttach" && p.Params["autoAttach"] == true {
			switch p.SessionID {
			case "":
				send(attached("parent", "parent-target", "worker", "http://fixture/parent.js"))
			case "parent":
				next := attached("child", "child-target", "worker", "http://fixture/child.js")
				next.SessionID = "parent"
				send(next)
			case "child":
				send(packet{Method: "Target.detachedFromTarget", Params: map[string]any{"sessionId": "parent"}})
				send(packet{SessionID: "parent", Method: "Target.detachedFromTarget", Params: map[string]any{"sessionId": "child"}})
				send(packet{Method: "Target.detachedFromTarget", Params: map[string]any{"sessionId": "parent"}})
				once.Do(func() { close(ready) })
			}
		}
		reply(p, send, map[string]any{})
	})
	defer server.Close()
	c := workerObserver(t, server)
	select {
	case <-ready:
	case <-time.After(time.Second):
		t.Fatal("missing detach sequence")
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if len(evidenceRows(t, c.Store, "a", evidence.Query{Kind: "Target.detachedFromTarget", TargetID: "child-target"})) > 0 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	coverage, err := c.Stop()
	if err != nil {
		t.Fatal(err)
	}
	if len(evidenceRows(t, c.Store, "a", evidence.Query{Kind: "Target.observerClosed", TargetID: "child-target"})) != 1 || len(evidenceRows(t, c.Store, "a", evidence.Query{Kind: "Target.detachedFromTarget", TargetID: "child-target"})) != 1 {
		t.Fatal("observed and derived events conflated")
	}
	for _, target := range coverage.Targets {
		if target.State != "detached" {
			t.Fatal("observed state downgraded", target)
		}
	}
}
