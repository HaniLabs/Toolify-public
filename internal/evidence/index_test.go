package evidence

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// Retain the prior linear semantics as an independent oracle for indexed
// retrieval. Compare identities and ordering, not index implementation details.
func linearReference(events []Event, account string, q Query) []Event {
	limit := q.Limit
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	out := []Event{}
	for _, v := range events {
		if v.AccountID != account || v.Sequence <= q.After {
			continue
		}
		if q.RunID != "" && q.RunID != v.RunID || q.Kind != "" && q.Kind != v.Kind || q.RequestID != "" && q.RequestID != v.RequestID || q.TargetID != "" && q.TargetID != v.TargetID || q.SessionID != "" && q.SessionID != v.SessionID || q.Resource != "" && q.Resource != v.Artifact || q.ProcessID != 0 && q.ProcessID != v.ProcessID {
			continue
		}
		if q.ActionID != "" {
			found := false
			for _, link := range v.Links {
				if link.ActionID == q.ActionID {
					found = true
				}
			}
			if !found {
				continue
			}
		}
		if q.URL != "" {
			url, _ := v.Data["url"].(string)
			if v.Kind == "network.http.flow" {
				url, _ = v.Data["origin"].(string)
			}
			if !strings.Contains(url, q.URL) {
				continue
			}
		}
		out = append(out, v)
		if len(out) == limit {
			break
		}
	}
	return out
}
func eventIDs(events []Event) []string {
	out := []string{}
	for _, v := range events {
		out = append(out, v.ID)
	}
	return out
}

func TestIndexedFiltersMatchJournalAcrossRestartAndDeletion(t *testing.T) {
	root := t.TempDir()
	s, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 240; i++ {
		_, err = s.Append(Event{AccountID: fmt.Sprintf("a%d", i%3), RunID: fmt.Sprintf("run%d", i%7), EnvironmentID: "env", Kind: fmt.Sprintf("kind%d", i%4), RequestID: fmt.Sprintf("request%d", i%5), TargetID: fmt.Sprintf("target%d", i%6), SessionID: fmt.Sprintf("session%d", i%8), ProcessID: i%9 + 1, Links: []Link{{ActionID: fmt.Sprintf("action%d", i%11)}, {ActionID: fmt.Sprintf("action%d", i%11)}}, Data: map[string]any{"url": fmt.Sprintf("https://example.test/path/%d", i%13)}}, nil)
		if err != nil {
			t.Fatal(err)
		}
	}
	check := func() {
		t.Helper()
		snapshot := allEvents(t, s)
		for _, account := range []string{"a0", "a1", "a2", "foreign"} {
			for _, after := range []uint64{0, 30, 157, 240, 999} {
				for _, q := range []Query{{}, {RunID: "run1"}, {Kind: "kind2"}, {RequestID: "request1"}, {TargetID: "target2"}, {SessionID: "session3"}, {ProcessID: 4}, {ActionID: "action4"}, {URL: "path/1"}, {Resource: "absent"}, {Kind: "absent"}, {RunID: "run1", Kind: "kind2", ProcessID: 4}, {ActionID: "action4", TargetID: "target2", URL: "path/1"}} {
					q.After = after
					q.Limit = 7
					if got, want := eventIDs(mustSearch(t, s, account, q)), eventIDs(linearReference(snapshot, account, q)); !reflect.DeepEqual(got, want) {
						t.Fatalf("%s %+v: got %v want %v", account, q, got, want)
					}
				}
			}
		}
	}
	check()
	if err = s.DeleteRun("a1", "run1"); err != nil {
		t.Fatal(err)
	}
	check()
	s, err = New(root)
	if err != nil {
		t.Fatal(err)
	}
	check()
	if len(s.candidates("foreign", Query{})) != 0 {
		t.Fatal("foreign candidate posting")
	}
	if len(s.candidates("a0", Query{ActionID: "action4"})) >= len(s.events)/10 {
		t.Fatal("selective query still scans full journal")
	}
}

func TestAppendAndHandoffRewriteKeepIndexesDetached(t *testing.T) {
	root := t.TempDir()
	s, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	links := []Link{{ActionID: "original"}}
	v, err := s.Append(Event{RunID: "run", AccountID: "a", EnvironmentID: "env", Kind: "auth.handoff", Links: links, Data: map[string]any{"value": "original"}}, []byte("private"))
	if err != nil {
		t.Fatal(err)
	}
	links[0].ActionID = "caller-mutated"
	v.Links[0].ActionID = "returned-mutated"
	v.Data["value"] = "returned-mutated"
	got := mustSearch(t, s, "a", Query{ActionID: "original", Resource: v.Artifact})
	if len(got) != 1 || got[0].Data["value"] != "original" {
		t.Fatal(got)
	}
	if len(mustSearch(t, s, "a", Query{ActionID: "returned-mutated"})) != 0 {
		t.Fatal("caller modified index")
	}
	if err = s.ForgetHandoffs("a"); err != nil {
		t.Fatal(err)
	}
	if len(mustSearch(t, s, "a", Query{Resource: v.Artifact})) != 0 {
		t.Fatal("forgotten artifact remained indexed")
	}
	if _, err = s.Raw("a", "run", v.Artifact); err == nil {
		t.Fatal("forgotten raw material accessible")
	}
	if len(mustSearch(t, s, "a", Query{ActionID: "original"})) != 1 {
		t.Fatal("redacted provenance lost")
	}
	s, err = New(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(mustSearch(t, s, "a", Query{Resource: v.Artifact})) != 0 || len(mustSearch(t, s, "a", Query{ActionID: "original"})) != 1 {
		t.Fatal("rewrite index lost across restart")
	}
}

func TestJournalRejectsInvalidIndexOrderingWithoutRewriting(t *testing.T) {
	for _, mode := range []string{"duplicate", "descending", "zero", "foreign-scope"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			s, err := New(root)
			if err != nil {
				t.Fatal(err)
			}
			a, err := s.Append(Event{RunID: "run", AccountID: "a", EnvironmentID: "env"}, nil)
			if err != nil {
				t.Fatal(err)
			}
			b := a
			b.ID = "another"
			b.Sequence = 2
			switch mode {
			case "duplicate":
				b.Sequence = 1
			case "descending":
				a.Sequence = 3
			case "zero":
				b.Sequence = 0
			case "foreign-scope":
				b.AccountID = "../outside"
			}
			first, _ := json.Marshal(a)
			second, _ := json.Marshal(b)
			content := append(append(first, '\n'), append(second, '\n')...)
			path := filepath.Join(root, "events.jsonl")
			if err = os.WriteFile(path, content, 0600); err != nil {
				t.Fatal(err)
			}
			if _, err = New(root); err == nil {
				t.Fatal("corrupt ordering accepted")
			}
			after, _ := os.ReadFile(path)
			if string(after) != string(content) {
				t.Fatal("committed corruption rewritten")
			}
		})
	}
}

func BenchmarkEvidenceSearch(b *testing.B) {
	// Synthetic journal; cached filesystem reads are not production throughput.
	events := []Event{}
	for i := 0; i < 100000; i++ {
		events = append(events, Event{AccountID: fmt.Sprintf("a%d", i%10), RunID: fmt.Sprintf("run%d", i%1000), Kind: "request", Data: map[string]any{"url": "https://example.test"}})
	}
	store := journalFixture(b, events)
	snapshot := allEvents(b, store)
	q := Query{RunID: "run990", After: 90000, Limit: 5}
	b.Run("indexed_disk", func(b *testing.B) {
		b.ReportAllocs()
		b.ReportMetric(float64(len(store.candidates("a0", q))), "candidate-events/op")
		for i := 0; i < b.N; i++ {
			_ = mustSearch(b, store, "a0", q)
		}
	})
	b.Run("linear_memory_reference", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			rows := linearReference(snapshot, "a0", q)
			data, _ := json.Marshal(rows)
			var out []Event
			_ = json.Unmarshal(data, &out)
		}
	})
}

func TestNetworkOriginSearchDoesNotInspectPrivateURL(t *testing.T) {
	s, e := New(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	event, e := s.Append(Event{AccountID: "a", RunID: "r", EnvironmentID: "e", Kind: "network.http.flow", Data: map[string]any{"origin": "http://127.0.0.1:7345"}}, []byte(`{"url":"http://127.0.0.1:7345/private-path?token=secret-value"}`))
	if e != nil {
		t.Fatal(e)
	}
	rows := mustSearch(t, s, "a", Query{URL: "127.0.0.1:7345"})
	if len(rows) != 1 || rows[0].ID != event.ID {
		t.Fatal(rows)
	}
	for _, q := range []string{"private-path", "secret-value"} {
		if len(mustSearch(t, s, "a", Query{URL: q})) != 0 {
			t.Fatal("private network original searchable")
		}
	}
	if len(mustSearch(t, s, "b", Query{URL: "127.0.0.1:7345"})) != 0 {
		t.Fatal("foreign network event searchable")
	}
}
