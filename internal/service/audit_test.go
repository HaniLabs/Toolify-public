package service

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func auditTestService(t *testing.T) *Service {
	t.Helper()
	s, err := New(t.TempDir(), "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func auditPage(t *testing.T, s *Service, args map[string]any) AuditPage {
	t.Helper()
	v, err := s.Call(context.Background(), "owner", "audit.query", args)
	if err != nil {
		t.Fatal(err)
	}
	return v.(AuditPage)
}

func TestAuditSnapshotFiltersAndPrivateProjection(t *testing.T) {
	s := auditTestService(t)
	for _, op := range []string{"evidence.search", "workflow.run", "evidence.artifact"} {
		if e := s.appendAudit(map[string]any{"at": time.Now().UTC(), "principal": "agent", "operation": op, "account_id": "a", "success": true, "secret": "NEVER-RETURN", "result": map[string]any{"password": "NEVER-RETURN"}}); e != nil {
			t.Fatal(e)
		}
	}
	page := auditPage(t, s, map[string]any{"account_id": "a", "limit": 1})
	if len(page.Entries) != 1 || !page.HasMore {
		t.Fatal(page)
	}
	end := page.SnapshotBytes
	first := page.Next
	s.audit("agent", "later", "a", nil)
	var entries = append([]AuditEntry{}, page.Entries...)
	for page.HasMore {
		page = auditPage(t, s, map[string]any{"account_id": "a", "limit": 1, "after": page.Next})
		if page.SnapshotBytes != end {
			t.Fatal("snapshot moved")
		}
		entries = append(entries, page.Entries...)
	}
	if len(entries) != 3 || entries[0].Operation != "evidence.search" || entries[2].Operation != "evidence.artifact" {
		t.Fatal(entries)
	}
	raw, _ := json.Marshal(entries)
	if bytes.Contains(raw, []byte("NEVER-RETURN")) || bytes.Contains(raw, []byte("result")) {
		t.Fatal("private fields returned")
	}
	for _, args := range []map[string]any{{"after": first, "account_id": "b"}, {"after": first + "x", "account_id": "a"}, {"limit": 101}, {"unexpected": "value"}} {
		if _, e := s.Call(context.Background(), "owner", "audit.query", args); e == nil {
			t.Fatal("invalid cursor/filter accepted", args)
		}
	}
	for _, op := range []string{"audit.query", "audit.status"} {
		if _, e := s.Call(context.Background(), "agent", op, nil); e == nil {
			t.Fatal("delegated audit access")
		}
	}
	page = auditPage(t, s, map[string]any{"operation": "audit.query", "principal": "agent", "success": false})
	if len(page.Entries) != 1 || *page.Entries[0].Success {
		t.Fatal("denied access was not audited", page)
	}
	if e := s.Close(); e != nil {
		t.Fatal(e)
	}
	reopened, e := New(s.root, "missing-go", "missing-cua")
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	if _, e = reopened.Call(context.Background(), "owner", "audit.query", map[string]any{"after": first, "account_id": "a"}); e == nil {
		t.Fatal("cursor survived restart")
	}
	if page = auditPage(t, reopened, map[string]any{"account_id": "a", "principal": "agent"}); len(page.Entries) != 4 {
		t.Fatal("history not preserved", page)
	}
}

func TestAuditSparseScanAdvancesWithinBudget(t *testing.T) {
	s := auditTestService(t)
	row, _ := json.Marshal(map[string]any{"at": time.Now().UTC(), "operation": "irrelevant", "principal": strings.Repeat("a", 200), "success": true})
	data := bytes.Repeat(append(row, '\n'), 6000)
	last, _ := json.Marshal(map[string]any{"at": time.Now().UTC(), "operation": "wanted", "success": true})
	data = append(data, append(last, '\n')...)
	if e := os.WriteFile(filepath.Join(s.root, "audit.jsonl"), data, 0600); e != nil {
		t.Fatal(e)
	}
	page := auditPage(t, s, map[string]any{"operation": "wanted"})
	if len(page.Entries) != 0 || !page.HasMore || page.ScannedBytes <= 0 || page.ScannedBytes > auditScanLimit {
		t.Fatal(page)
	}
	page = auditPage(t, s, map[string]any{"operation": "wanted", "after": page.Next})
	if len(page.Entries) != 1 || page.HasMore || page.ScannedBytes > auditScanLimit {
		t.Fatal(page)
	}
}

func TestAuditCorruptionAndWriteHealth(t *testing.T) {
	for _, tail := range []string{`{"at":`, "{}\n", `{"at":"2026-10-23T00:00:00Z","operation":"one","operation":"two"}` + "\n", strings.Repeat("x", auditLineLimit) + "\n"} {
		t.Run(tail[:min(len(tail), 12)], func(t *testing.T) {
			s := auditTestService(t)
			if e := os.WriteFile(filepath.Join(s.root, "audit.jsonl"), []byte(tail), 0600); e != nil {
				t.Fatal(e)
			}
			if _, e := s.Call(context.Background(), "owner", "audit.query", nil); e == nil {
				t.Fatal("corrupt audit accepted")
			}
		})
	}
	s := auditTestService(t)
	path := filepath.Join(s.root, "audit.jsonl")
	if e := os.Mkdir(path, 0700); e != nil {
		t.Fatal(e)
	}
	// The business response must not become a retriable failure after completion.
	if _, e := s.Call(context.Background(), "owner", "capabilities", nil); e != nil {
		t.Fatal(e)
	}
	v, e := s.Call(context.Background(), "owner", "audit.status", nil)
	if e != nil {
		t.Fatal(e)
	}
	health := v.(AuditHealth)
	if !health.Fenced || health.FailedWrites < 1 || health.HistoricalCompleteness == "" {
		t.Fatal(health)
	}
	if e = os.Remove(path); e != nil {
		t.Fatal(e)
	}
	if e = s.appendAudit(map[string]any{"at": time.Now(), "operation": "after-failure"}); e == nil {
		t.Fatal("fenced writer resumed")
	}
}

func TestAuditConcurrentWritersAndReplacement(t *testing.T) {
	s := auditTestService(t)
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() { defer wg.Done(); s.audit("agent", "evidence.search", "a", nil) }()
	}
	wg.Wait()
	page := auditPage(t, s, map[string]any{"account_id": "a"})
	if len(page.Entries) != 20 || page.Health.SyncedWrites != 20 || page.Health.Fenced {
		t.Fatal(page)
	}
	path := filepath.Join(s.root, "audit.jsonl")
	if e := os.Rename(path, path+".old"); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(path, []byte{}, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := s.Call(context.Background(), "owner", "audit.query", nil); e == nil {
		t.Fatal("replacement accepted")
	}
	if !s.auditHealth.Fenced {
		t.Fatal("replacement not fenced")
	}
}

func TestAuditDisappearanceDoesNotReportEmptyHistoryOrRecreate(t *testing.T) {
	s := auditTestService(t)
	s.audit("agent", "evidence.search", "a", nil)
	path := filepath.Join(s.root, "audit.jsonl")
	if e := os.Rename(path, path+".preserved"); e != nil {
		t.Fatal(e)
	}
	if _, e := s.Call(context.Background(), "owner", "audit.query", nil); e == nil {
		t.Fatal("missing known audit file reported as empty history")
	}
	if _, e := os.Stat(path); !os.IsNotExist(e) {
		t.Fatal("missing audit file was recreated", e)
	}
	if !s.auditHealth.Fenced || s.auditHealth.FailedWrites != 1 {
		t.Fatal("missing-file append was not fenced", s.auditHealth)
	}
	if _, e := os.Stat(path + ".preserved"); e != nil {
		t.Fatal("original audit not preserved", e)
	}
}
