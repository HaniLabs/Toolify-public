package evidence

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func journalFixture(t testing.TB, events []Event) *Store {
	t.Helper()
	root := t.TempDir()
	if _, err := New(root); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(root, "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	enc := json.NewEncoder(f)
	for i := range events {
		events[i].ID = fmt.Sprintf("event%d", i)
		events[i].Sequence = uint64(i + 1)
		if events[i].EnvironmentID == "" {
			events[i].EnvironmentID = "env"
		}
		if err := enc.Encode(events[i]); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	return s
}
func collectPages(t *testing.T, s *Store, account string, q Query) ([]Event, []Pagination) {
	t.Helper()
	events := []Event{}
	pages := []Pagination{}
	for n := 0; n < 100; n++ {
		p, err := s.SearchPage(context.Background(), account, q)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(p.Events)
		if len(raw) != p.Pagination.EventBytes || len(raw) > SearchPageBytes || p.Pagination.Scanned > SearchPageCandidates || len(p.Events) > p.Pagination.Limit {
			t.Fatal("page bounds", p.Pagination, len(raw))
		}
		events = append(events, p.Events...)
		pages = append(pages, p.Pagination)
		if !p.Pagination.HasMore {
			return events, pages
		}
		if p.Pagination.NextAfter <= q.After {
			t.Fatal("nonadvancing cursor")
		}
		q.After = p.Pagination.NextAfter
	}
	t.Fatal("unbounded pagination")
	return nil, nil
}
func TestSearchPageSparseEmptyContinuationAndScope(t *testing.T) {
	events := make([]Event, SearchPageCandidates+12)
	for i := range events {
		events[i] = Event{AccountID: "a", RunID: "r", Kind: "request", Data: map[string]any{"url": "https://example.test/no-match"}}
	}
	events[len(events)-1].Data["url"] = "https://example.test/needle"
	s := journalFixture(t, events)
	got, pages := collectPages(t, s, "a", Query{URL: "needle"})
	if len(got) != 1 || len(pages) != 2 || pages[0].Returned != 0 || pages[0].StopReason != "scan_limit" || pages[0].NextAfter != SearchPageCandidates {
		t.Fatal("sparse continuation", len(got), pages)
	}
	if got, p := collectPages(t, s, "foreign", Query{URL: "needle"}); len(got) != 0 || len(p) != 1 || p[0].Scanned != 0 {
		t.Fatal("scope disclosure")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.SearchPage(ctx, "a", Query{}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
func TestSearchPageByteLimitDoesNotSkipOrMutateEvents(t *testing.T) {
	events := []Event{}
	for i := 0; i < 4; i++ {
		events = append(events, Event{AccountID: "a", RunID: "r", Kind: "large", Data: map[string]any{"payload": strings.Repeat("x", 3<<20)}})
	}
	s := journalFixture(t, events)
	got, pages := collectPages(t, s, "a", Query{Limit: 200})
	if len(got) != 4 || len(pages) != 2 || pages[0].Returned != 2 || pages[0].StopReason != "byte_limit" || pages[0].NextAfter != 2 {
		t.Fatal(len(got), pages)
	}
	got[0].Data["payload"] = "changed"
	fresh, err := s.SearchPage(context.Background(), "a", Query{Limit: 1})
	if err != nil || fresh.Events[0].Data["payload"] == "changed" {
		t.Fatal("page mutated journal", err)
	}
	if err := s.DeleteRun("a", "r"); err != nil {
		t.Fatal(err)
	}
	appended, err := s.Append(Event{AccountID: "a", RunID: "new", EnvironmentID: "env", Kind: "new"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if appended.Sequence <= got[len(got)-1].Sequence {
		t.Fatal("deletion reused cursor")
	}
	reopened, err := New(s.root)
	if err != nil {
		t.Fatal(err)
	}
	final, _ := collectPages(t, reopened, "a", Query{After: pages[0].NextAfter})
	if len(final) != 1 || final[0].ID != appended.ID {
		t.Fatal("restart/deletion cursor")
	}
}
func TestSearchPageAllFiltersMatchLegacySelection(t *testing.T) {
	events := []Event{}
	for i := 0; i < 400; i++ {
		events = append(events, Event{AccountID: fmt.Sprintf("a%d", i%2), RunID: fmt.Sprintf("r%d", i%3), Kind: fmt.Sprintf("k%d", i%4), ProcessID: i%5 + 1, RequestID: fmt.Sprintf("request%d", i%7), TargetID: "target", SessionID: "session", Links: []Link{{ActionID: fmt.Sprintf("action%d", i%9)}}, Data: map[string]any{"url": fmt.Sprintf("https://example.test/%d", i%11)}})
	}
	s := journalFixture(t, events)
	for _, q := range []Query{{Limit: 7}, {RunID: "r1", Limit: 9}, {ProcessID: 3, Kind: "k2", After: 15, Limit: 13}, {URL: "/1", TargetID: "target", SessionID: "session", Limit: 4}, {ActionID: "action2", RequestID: "request4", Limit: 1}} {
		got, _ := collectPages(t, s, "a0", q)
		q.Limit = 200
		want := linearReference(allEvents(t, s), "a0", q)
		if !reflect.DeepEqual(eventIDs(got), eventIDs(want)) {
			t.Fatal("selection diverged", q, eventIDs(got), eventIDs(want))
		}
	}
}
