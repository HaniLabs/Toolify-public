package collector

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

func TestConsoleClockRedactionAndSourceOriginBoundary(t *testing.T) {
	s, err := evidence.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	c := &CDP{Scope: Scope{RunID: "run", AccountID: "a", EnvironmentID: "env"}, Store: s, Modules: []string{"cdp-console"}, Origins: []string{"https://allowed.example"}, coverage: evidence.Coverage{Missing: map[string]uint64{}}}
	ts := 1792640000123.0
	c.observeBrowser(packet{Method: "Runtime.consoleAPICalled", Params: map[string]any{"timestamp": ts, "type": "log", "args": []any{map[string]any{"type": "string", "value": "private-text"}, map[string]any{"type": "string", "value": `{"token":"private-token","count":3}`}, map[string]any{"type": "object", "description": "private-description", "objectId": "never-evaluate"}}}})
	rows := evidenceRows(t, s, "a", evidence.Query{})
	if len(rows) != 1 {
		t.Fatal(rows)
	}
	raw, _ := json.Marshal(rows[0])
	if strings.Contains(string(raw), "private-") || strings.Contains(string(raw), "never-evaluate") {
		t.Fatal("console secret leaked", string(raw))
	}
	delta := rows[0].Clock.Normalized.Sub(time.UnixMilli(int64(ts)))
	if delta < 0 {
		delta = -delta
	}
	if rows[0].Clock.Unit != "unix-milliseconds" || delta > time.Millisecond {
		t.Fatal("runtime timestamp treated as monotonic seconds", rows[0].Clock)
	}
	if !c.allowedResource("https://allowed.example/app.js") || c.allowedResource("https://allowed.example.attacker/x") || c.allowedResource("https://user@allowed.example/x") || c.allowedResource("file:///secret") {
		t.Fatal("resource scope bypass")
	}
	if err = ValidateModules([]string{"cdp-network", "native-all"}); err == nil {
		t.Fatal("unsupported collector silently admitted")
	}
}
func TestExtractionQueueAndSourceBudgetsReportMissingEvidence(t *testing.T) {
	store, _ := evidence.New(t.TempDir())
	c := &CDP{Scope: Scope{RunID: "run", AccountID: "a", EnvironmentID: "env"}, Store: store, queue: make(chan func(context.Context), 1), coverage: evidence.Coverage{Missing: map[string]uint64{}}}
	c.extract("Network.body", map[string]any{"request_id": "first"}, func(context.Context) {})
	c.extract("Network.body", map[string]any{"request_id": "overflow"}, func(context.Context) { t.Error("overflow executed") })
	fn := <-c.queue
	fn(context.Background())
	c.bodies.Done()
	c.bodies.Wait()
	rows := evidenceRows(t, store, "a", evidence.Query{})
	if len(rows) != 1 || rows[0].Data["request_id"] != "overflow" || rows[0].Data["missing_reason"] == nil || c.coverage.Missing["64-entry extraction queue full"] != 1 {
		t.Fatal("queue overflow disappeared", rows)
	}
	for i := 0; i < 128; i++ {
		if reason := c.sourceBudget(fmt.Sprint(i)); reason != "" {
			t.Fatal(reason)
		}
	}
	if c.sourceBudget("new") != "128-source budget reached" || c.sourceBudget("0") != "duplicate" {
		t.Fatal("source budget not enforced")
	}
}
