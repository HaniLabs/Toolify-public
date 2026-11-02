package evidence

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mustSearch(t testing.TB, s *Store, account string, q Query) []Event {
	t.Helper()
	rows, err := s.Search(account, q)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}
func allEvents(t testing.TB, s *Store) []Event {
	t.Helper()
	f, err := s.openJournal()
	if err != nil {
		t.Fatal(err)
	}
	if f != nil {
		defer f.Close()
	}
	out := []Event{}
	for pos := range s.events {
		v, err := s.readEvent(f, pos)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, v)
	}
	return out
}

func TestJournalPayloadsOnDiskAndCheckedLookup(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	value, err := s.Append(Event{AccountID: "a", RunID: "r", EnvironmentID: "env", Kind: "test", Data: map[string]any{"text": strings.Repeat("x", 1<<20)}}, []byte("protected"))
	if err != nil {
		t.Fatal(err)
	}
	if s.events[0].Data != nil || len(s.records) != 1 || s.records[0].Length < 1<<20 {
		t.Fatal("payload retained in memory")
	}
	found, ok, err := s.Find("a", "r", value.ID)
	if err != nil || !ok || found.Data["text"] != value.Data["text"] {
		t.Fatal("exact disk lookup", err)
	}
	if _, ok, err := s.Find("b", "r", value.ID); err != nil || ok {
		t.Fatal("foreign lookup", err)
	}
	found.Data["text"] = "mutated"
	if mustSearch(t, s, "a", Query{})[0].Data["text"] == "mutated" {
		t.Fatal("caller mutation")
	}
	path := filepath.Join(s.root, "events.jsonl")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	changed := bytes.Replace(raw, []byte("xxxx"), []byte("yyyy"), 1)
	if bytes.Equal(changed, raw) {
		t.Fatal("fixture unchanged")
	}
	if err = os.WriteFile(path, changed, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Search("a", Query{}); err == nil {
		t.Fatal("changed payload returned")
	}
	if _, err = s.SearchPage(context.Background(), "a", Query{}); err == nil {
		t.Fatal("changed payload paged")
	}
	if _, _, err = s.Find("a", "r", value.ID); err == nil {
		t.Fatal("changed event found")
	}
	if _, err = s.Raw("a", "r", value.Artifact); err == nil {
		t.Fatal("raw released from changed reference")
	}
	if err = s.DeleteRun("a", "r"); err == nil {
		t.Fatal("corrupt journal rewritten")
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(after, changed) {
		t.Fatal("failed rewrite changed evidence")
	}
	if _, err = os.Stat(filepath.Join(s.root, "raw", value.Artifact)); err != nil {
		t.Fatal("failed rewrite removed raw", err)
	}
}
func TestJournalUnavailableDoesNotBecomeEmptyHistory(t *testing.T) {
	s := journalFixture(t, []Event{{AccountID: "a", RunID: "r", Kind: "action.start"}})
	if err := os.Truncate(filepath.Join(s.root, "events.jsonl"), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Search("a", Query{Kind: "never-observed"}); err == nil {
		t.Fatal("storage loss became absent action")
	}
	if _, err := s.SearchPage(context.Background(), "a", Query{After: 999}); err == nil {
		t.Fatal("storage loss became exhausted cursor")
	}
	if _, err := s.Append(Event{AccountID: "a", RunID: "r", EnvironmentID: "env", Kind: "next"}, nil); err == nil {
		t.Fatal("append ignored changed journal")
	}
}
func TestJournalLegacyCRLFAndStreamingMaintenance(t *testing.T) {
	root := t.TempDir()
	s, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	one, err := s.Append(Event{AccountID: "a", RunID: "r", EnvironmentID: "env", Kind: "auth.handoff", Data: map[string]any{"value": "redacted"}}, []byte("old secret"))
	if err != nil {
		t.Fatal(err)
	}
	two, err := s.Append(Event{AccountID: "a", RunID: "other", EnvironmentID: "env", Kind: "test", Data: map[string]any{"text": "retain"}}, []byte("keep"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "events.jsonl")
	raw, _ := os.ReadFile(path)
	raw = bytes.ReplaceAll(raw, []byte("\n"), []byte("\r\n"))
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	s, err = New(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(mustSearch(t, s, "a", Query{})) != 2 {
		t.Fatal("CRLF offsets")
	}
	if err = s.ForgetHandoffs("a"); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Raw("a", "r", one.Artifact); err == nil {
		t.Fatal("forgotten secret available")
	}
	if raw, err = s.Raw("a", "other", two.Artifact); err != nil || string(raw) != "keep" {
		t.Fatal("unrelated raw lost", err)
	}
	if err = s.DeleteRun("a", "r"); err != nil {
		t.Fatal(err)
	}
	s, err = New(root)
	if err != nil {
		t.Fatal(err)
	}
	got := mustSearch(t, s, "a", Query{})
	if len(got) != 1 || got[0].ID != two.ID || got[0].Data["text"] != "retain" {
		t.Fatal("rewrite/restart lost record")
	}
	if s.events[0].Data != nil {
		t.Fatal("rewrite retained payload")
	}
}
func TestJournalReadBudgetContinuesSparseLargeRecords(t *testing.T) {
	events := []Event{}
	for i := 0; i < 12; i++ {
		url := "miss"
		if i == 11 {
			url = "needle"
		}
		events = append(events, Event{AccountID: "a", RunID: "r", Kind: "large", Data: map[string]any{"url": url, "text": strings.Repeat("x", 3<<20)}})
	}
	s := journalFixture(t, events)
	rows, pages := collectPages(t, s, "a", Query{URL: "needle"})
	if len(rows) != 1 || len(pages) != 2 || pages[0].StopReason != "read_limit" || pages[0].Returned != 0 {
		t.Fatal("read budget cursor", pages)
	}
	for _, p := range pages {
		if p.JournalReadBytes > SearchPageReadBytes {
			t.Fatal("read budget exceeded")
		}
	}
}
