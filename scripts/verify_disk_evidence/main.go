// Synthetic payload-retention measurement; not production throughput or RSS.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}
func check(ok bool, message string) {
	if !ok {
		panic(message)
	}
}
func heap() uint64 {
	runtime.GC()
	runtime.GC() // Discard pooled encoding buffers from fixture creation before measuring.
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}
func seed(root string) {
	s, err := evidence.New(root)
	must(err)
	payload := strings.Repeat("x", 2<<20)
	for i := 0; i < 64; i++ {
		run := "retain"
		if i < 32 {
			run = "delete"
		}
		_, err = s.Append(evidence.Event{AccountID: "synthetic", EnvironmentID: "env", RunID: run, Kind: "test.synthetic", Data: map[string]any{"payload": payload, "ordinal": i, "url": "https://example.test/miss"}}, nil)
		must(err)
	}
	_, err = s.Append(evidence.Event{AccountID: "synthetic", EnvironmentID: "env", RunID: "auth", Kind: "auth.handoff", Data: map[string]any{"url": "https://example.test/needle"}}, []byte("synthetic session material"))
	must(err)
}
func main() {
	root, err := os.MkdirTemp("work", "disk-evidence-measure-")
	must(err)
	defer os.RemoveAll(root) // only this invocation's private synthetic fixture
	seed(root)
	info, err := os.Stat(filepath.Join(root, "events.jsonl"))
	must(err)
	before := heap()
	started := time.Now()
	s, err := evidence.New(root)
	must(err)
	elapsed := time.Since(started)
	after := heap()
	retained := int64(after) - int64(before)
	check(retained < 32<<20, "payloads retained in heap")
	checks := map[string]bool{"retained_heap_below_32_mib_for_128_mib_payloads": true}
	page, err := s.SearchPage(context.Background(), "synthetic", evidence.Query{URL: "needle", Limit: 200})
	must(err)
	check(len(page.Events) == 0 && page.Pagination.StopReason == "read_limit", "expected read-limited empty page")
	pages := 1
	for page.Pagination.HasMore {
		page, err = s.SearchPage(context.Background(), "synthetic", evidence.Query{URL: "needle", After: page.Pagination.NextAfter, Limit: 200})
		must(err)
		pages++
		check(page.Pagination.JournalReadBytes <= evidence.SearchPageReadBytes, "read budget exceeded")
	}
	check(len(page.Events) == 1 && pages > 1, "sparse continuation lost result")
	event := page.Events[0]
	checks["read_limited_sparse_continuation"] = true
	found, ok, err := s.Find("synthetic", "auth", event.ID)
	must(err)
	check(ok && found.ID == event.ID, "exact lookup failed")
	_, ok, err = s.Find("foreign", "auth", event.ID)
	must(err)
	check(!ok, "foreign lookup leaked")
	checks["exact_scoped_lookup"] = true
	rotation, err := s.RotateKey(context.Background(), s.KeyStatus().ActiveKeyID)
	must(err)
	raw, err := s.Raw("synthetic", "auth", event.Artifact)
	must(err)
	check(rotation.VerifiedArtifacts == 1 && string(raw) == "synthetic session material", "rotated artifact changed")
	checks["protected_artifact_rotation"] = true
	must(s.ForgetHandoffs("synthetic"))
	_, err = s.Raw("synthetic", "auth", event.Artifact)
	check(err != nil, "forgotten handoff remained executable")
	checks["streamed_handoff_removal"] = true
	must(s.DeleteRun("synthetic", "delete"))
	s, err = evidence.New(root)
	must(err)
	events, err := s.Search("synthetic", evidence.Query{RunID: "retain", Limit: 200})
	must(err)
	check(len(events) == 32 && events[0].Data["ordinal"] == float64(32) && len(events[0].Data["payload"].(string)) == 2<<20, "rewrite/restart changed retained data")
	events, err = s.Search("synthetic", evidence.Query{RunID: "delete"})
	must(err)
	check(len(events) == 0, "deleted run returned")
	checks["streamed_deletion_and_restart"] = true
	runtime.KeepAlive(s)
	report := map[string]any{"status": "passed", "synthetic": true, "scope": "Retained Go heap after GC for a synthetic journal; excludes peak heap, RSS, filesystem cache and production throughput", "journal_bytes": info.Size(), "payload_bytes": 128 << 20, "retained_heap_delta_bytes": retained, "startup_milliseconds": elapsed.Milliseconds(), "sparse_pages": pages, "checks": checks}
	encoded, err := json.MarshalIndent(report, "", "  ")
	must(err)
	fmt.Println(string(encoded))
}
