package collector

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

func testMacLog(t *testing.T) *MacLog {
	t.Helper()
	store, err := evidence.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	start := time.Unix(1700000000, 0).UTC()
	return &MacLog{Scope: Scope{RunID: "run", AccountID: "account", EnvironmentID: "env", ProcessID: 42}, Identity: "42:1:1", Session: "session", Store: store, started: start, last: start, seen: map[[32]byte]int{}, coverage: evidence.Coverage{Modules: map[string]string{MacLogModule: "snapshot-polling"}, Missing: map[string]uint64{}}}
}
func logTestRow(pid int, second float64, message string) json.RawMessage {
	return json.RawMessage(fmt.Sprintf(`{"pid":%d,"timestamp":%.6f,"tid":"123","activity_id":"18446744073709551615","kind":"log","message":%q}`, pid, second, message))
}
func TestMacLogDeduplicatesMultiplicityProtectsPayloadAndLinksOnlyTiming(t *testing.T) {
	c := testMacLog(t)
	now := c.started.Add(4 * time.Second)
	row := logTestRow(42, float64(c.started.Unix())+1, "private diagnostic")
	c.actions = []macLogAction{{ID: "action", Start: c.started, End: c.started.Add(2 * time.Second)}}
	for _, rows := range [][]json.RawMessage{{row, row}, {row, row}, {row, row, row}, {row}} {
		if err := c.record(macLogBatch{Rows: rows}, now); err != nil {
			t.Fatal(err)
		}
	}
	events := evidenceRows(t, c.Store, "account", evidence.Query{RunID: "run"})
	if len(events) != 3 {
		t.Fatalf("multiplicity lost or snapshot duplicated: %d", len(events))
	}
	for _, e := range events {
		if e.ProcessID != 42 || e.ThreadID != 123 || len(e.Links) != 1 || e.Links[0].Status != "inferred" || e.Clock.UncertaintyMS != -1 || e.Data["activity_id"] != "18446744073709551615" {
			t.Fatal(e)
		}
		metadata, _ := json.Marshal(e)
		if strings.Contains(string(metadata), "private diagnostic") {
			t.Fatal("raw text leaked")
		}
		raw, err := c.Store.Raw("account", "run", e.Artifact)
		if err != nil || !strings.Contains(string(raw), "private diagnostic") {
			t.Fatal(string(raw), err)
		}
		if _, err = c.Store.Raw("foreign", "run", e.Artifact); err == nil {
			t.Fatal("foreign raw admitted")
		}
	}
	if len(evidenceRows(t, c.Store, "foreign", evidence.Query{RunID: "run"})) != 0 {
		t.Fatal("foreign evidence admitted")
	}
}
func TestMacLogRejectsScopeTimeAndResourceOverflow(t *testing.T) {
	for _, row := range []json.RawMessage{logTestRow(99, 1700000001, "other"), logTestRow(42, 1699999999, "before"), logTestRow(42, 1700000100, "future"), json.RawMessage(`{"pid":42,"timestamp":1700000001,"kind":"log","tid":"0","activity_id":"0"}`)} {
		c := testMacLog(t)
		if err := c.record(macLogBatch{Rows: []json.RawMessage{row}}, c.started.Add(5*time.Second)); err == nil {
			t.Fatal("invalid entry admitted", string(row))
		}
		if len(evidenceRows(t, c.Store, "account", evidence.Query{})) != 0 {
			t.Fatal("invalid persisted")
		}
	}
	c := testMacLog(t)
	c.coverage.Events = 4096
	if err := c.record(macLogBatch{Rows: []json.RawMessage{logTestRow(42, 1700000001, "over")}, Limited: true, Oversized: 2}, c.started.Add(5*time.Second)); err != nil {
		t.Fatal(err)
	}
	if c.coverage.Missing["capture_budget_exhausted"] != 1 || c.coverage.Missing["snapshot_limit_observations"] != 1 || c.coverage.Missing["oversized_entry_observations"] != 2 || len(c.seen) != 0 || len(evidenceRows(t, c.Store, "account", evidence.Query{})) != 0 {
		t.Fatal(c.coverage)
	}
}
func TestMacLogIdentityChangeDiscardsWholeSnapshot(t *testing.T) {
	c := testMacLog(t)
	checks := 0
	c.check = func() error {
		checks++
		if checks == 2 {
			return errors.New("changed")
		}
		return nil
	}
	c.read = func(int, time.Time, time.Time) ([]byte, error) {
		return []byte(`{"rows":[` + string(logTestRow(42, 1700000001, "discard")) + `]}`), nil
	}
	if c.sample() == nil || checks != 2 {
		t.Fatal("identity transition admitted")
	}
	if len(evidenceRows(t, c.Store, "account", evidence.Query{})) != 0 {
		t.Fatal("changed-process evidence persisted")
	}
	c.check = func() error { return nil }
	c.last = time.Now().Add(time.Hour)
	if c.sample() == nil {
		t.Fatal("clock regression admitted")
	}
}
