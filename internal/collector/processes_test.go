package collector

import (
	"fmt"
	"testing"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

func TestProcessAdmissionEpochsAndBounds(t *testing.T) {
	root := processRow{PID: 10, Parent: 1, Identity: "10:100", Born: 100}
	rows := []processRow{root, {PID: 11, Parent: 10, Identity: "11:101", Born: 101}, {PID: 12, Parent: 11, Identity: "12:102", Born: 102}, {PID: 99, Parent: 1, Identity: "99:103", Born: 103}, {PID: 13, Parent: 11, Identity: "13:99", Born: 99}}
	got, missing, err := admittedProcesses(rows, 10, root.Identity)
	if err != nil || len(got) != 3 || got[2].ParentIdentity != "11:101" || missing["ambiguous_parent_epoch"] != 1 {
		t.Fatal(got, missing, err)
	}
	if _, _, err = admittedProcesses(rows, 10, "10:old"); err == nil {
		t.Fatal("recycled root accepted")
	}
	if _, _, err = admittedProcesses(append(rows, root), 10, root.Identity); err == nil {
		t.Fatal("ambiguous root accepted")
	}
	rows = []processRow{root}
	for i := 11; i < 90; i++ {
		rows = append(rows, processRow{PID: i, Parent: 10, Identity: fmt.Sprint(i), Born: 101})
	}
	got, missing, err = admittedProcesses(rows, 10, root.Identity)
	if err != nil || len(got) != 64 || missing["process_count_limit"] != 16 {
		t.Fatal(len(got), missing, err)
	}
	rows = []processRow{root}
	for i := 11; i < 17; i++ {
		rows = append(rows, processRow{PID: i, Parent: i - 1, Identity: fmt.Sprint(i), Born: 101})
	}
	got, missing, err = admittedProcesses(rows, 10, root.Identity)
	if err != nil || len(got) != 5 || missing["descendant_depth_limit"] != 1 {
		t.Fatal(got, missing, err)
	}
}

func TestProcessEvidenceAbsenceBudgetAndIsolation(t *testing.T) {
	store, err := evidence.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	c := ProcessTree{Scope: Scope{RunID: "run", AccountID: "a", EnvironmentID: "env", ProcessID: 10}, Identity: "root", Store: store, coverage: evidence.Coverage{Modules: map[string]string{ProcessModule: "enabled"}, Missing: map[string]uint64{}}, Links: func() []evidence.Link { return []evidence.Link{{ActionID: "action", Status: "observed"}} }}
	root := processRow{PID: 10, Identity: "root", Born: 100}
	parent := processRow{PID: 11, Parent: 10, Identity: "parent-old", Born: 101}
	child := processRow{PID: 12, Parent: 11, Identity: "child", Born: 102}
	now := time.Now().UTC()
	if err = c.recordSample([]processRow{root, parent, child}, now, now.Add(time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	parent.Identity = "parent-new"
	parent.Born = 103
	if err = c.recordSample([]processRow{root, parent}, now, now.Add(time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	rows := evidenceRows(t, store, "a", evidence.Query{RunID: "run", ProcessID: 12})
	if len(rows) != 2 || rows[1].Kind != "host.process.absent" || rows[1].Data["parent_identity"] != "parent-old" {
		t.Fatal(rows)
	}
	for _, row := range rows {
		if len(row.Links) != 1 || row.Links[0].Status != "inferred" || row.Clock.UncertaintyMS != 1 || row.Artifact != "" {
			t.Fatal(row)
		}
	}
	if len(evidenceRows(t, store, "other", evidence.Query{RunID: "run"})) != 0 {
		t.Fatal("account isolation failed")
	}
	c.coverage.Events = 4095
	if err = c.recordSample([]processRow{root}, now, now); err != nil {
		t.Fatal(err)
	}
	if c.coverage.Events != 4096 || c.coverage.Modules[ProcessModule] != "partial" || c.coverage.Missing["event_budget_exhausted"] != 1 {
		t.Fatal(c.coverage)
	}
	count := len(evidenceRows(t, store, "a", evidence.Query{RunID: "run"}))
	if err = c.recordSample([]processRow{root}, now, now); err != nil {
		t.Fatal(err)
	}
	if len(evidenceRows(t, store, "a", evidence.Query{RunID: "run"})) != count {
		t.Fatal("event cap exceeded")
	}
}

func TestNativeProcessActionLinksAreBoundedInferredIntervals(t *testing.T) {
	store, err := evidence.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	c := ProcessTree{Scope: Scope{RunID: "run", AccountID: "a", EnvironmentID: "env", ProcessID: 10}, Identity: "root", Store: store, coverage: evidence.Coverage{Modules: map[string]string{ProcessModule: "enabled"}, Missing: map[string]uint64{}}}
	root := processRow{PID: 10, Identity: "root", Born: 100}
	for i, action := range []string{"", "first", "second", ""} {
		if action != "" {
			c.BeginAction(action)
		}
		if i == 2 {
			c.EndAction("first")
		} // A stale end cannot clear the current interval.
		if i == 3 {
			c.EndAction("second")
		}
		if err := c.recordSample([]processRow{root}, time.Now(), time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	rows := evidenceRows(t, store, "a", evidence.Query{RunID: "run"})
	if len(rows) != 4 || len(rows[0].Links) != 0 || len(rows[3].Links) != 0 {
		t.Fatal(rows)
	}
	for i, id := range []string{"first", "second"} {
		links := rows[i+1].Links
		if len(links) != 1 || links[0].ActionID != id || links[0].Status != "inferred" {
			t.Fatal(links)
		}
	}
}
