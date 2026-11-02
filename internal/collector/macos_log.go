package collector

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"sync"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

const MacLogModule = "macos-unified-log"

type macLogFrame struct {
	ParentActivity string  `json:"parent_activity_id"`
	PID            int     `json:"pid"`
	Timestamp      float64 `json:"timestamp"`
	TID            string  `json:"tid"`
	Activity       string  `json:"activity_id"`
	Kind           string  `json:"kind"`
	Signpost       string  `json:"signpost_id"`
	SignpostType   int     `json:"signpost_type"`
	Level          int     `json:"level"`
}
type macLogBatch struct {
	Error       string            `json:"error"`
	Rows        []json.RawMessage `json:"rows"`
	Limited     bool              `json:"limited"`
	Oversized   uint64            `json:"oversized"`
	Unsupported uint64            `json:"unsupported"`
}
type macLogAction struct {
	ID         string
	Start, End time.Time
}

// MacLog periodically reads bounded OSLogStore snapshots in this service.
// Kernel identity is checked around every snapshot; no external observer survives
// a coordinator crash. UI interaction remains owned by Cua.
type MacLog struct {
	Scope             Scope
	Store             *evidence.Store
	Identity, Session string
	mu                sync.Mutex
	coverage          evidence.Coverage
	seen              map[[32]byte]int
	actions           []macLogAction
	bytes             int
	cancel            context.CancelFunc
	done              chan struct{}
	once              sync.Once
	err               error
	started, last     time.Time
	// Instance-local test seams; production always uses kernel identity and OSLog.
	read  func(int, time.Time, time.Time) ([]byte, error)
	check func() error
}

var _ Collector = (*MacLog)(nil)

func (c *MacLog) Start(ctx context.Context) error {
	if !MacLogAvailable() || c.Store == nil || c.Scope.ProcessID <= 1 || c.Identity == "" {
		return errors.New("unified log collection requires a bound macOS process and OSLog support")
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	c.started = time.Now().UTC()
	c.last = c.started
	c.coverage = evidence.Coverage{Collector: MacLogModule, Started: c.started, Modules: map[string]string{MacLogModule: "snapshot-polling"}, Missing: map[string]uint64{}, Limitations: []string{
		"OSLogStore snapshots every two seconds plus final snapshot; not live streaming or a complete OS archive",
		"exact current-user app PID and kernel birth identity checked before and after each snapshot; all windows in that process can contribute logs; helpers and shared services excluded",
		"OS buffering, retention, private redaction, disabled levels and loss are unknown; unscoped boundaries and unsupported entry classes are omitted; final snapshot does not prove all emitted messages arrived",
		"at most 4096 scanned entries and 8 MiB per snapshot, 32768 bytes per entry, 4096 retained events and 8 MiB per capture; scan deadline checked between entries, OS framework calls are not forcibly interruptible",
		"source NSDate epoch preserved; host wall-clock normalization with unmeasured uncertainty; clock regressions refuse further capture",
		"identical snapshot entries deduplicated by canonical payload hash and multiplicity; rotated identical entries or timestamp collisions can remain ambiguous",
		"action links use source timestamps within coordinator call intervals only; activity/signpost identifiers do not establish action causality",
		"raw message, format, subsystem, category, sender and signpost name remain encrypted; no private-data enablement or host logging changes",
	}}
	c.seen = map[[32]byte]int{}
	if c.read == nil {
		c.read = macLogSnapshot
	}
	if c.check == nil {
		c.check = func() error { _, e := processInventory(c.Scope.ProcessID, c.Identity); return e }
	}
	if err := c.sample(); err != nil {
		c.fail(err)
		return err
	}
	child, cancel := context.WithCancel(ctx)
	c.cancel = cancel
	c.done = make(chan struct{})
	go func() {
		defer close(c.done)
		tick := time.NewTicker(2 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-child.Done():
				return
			case <-tick.C:
				if err := c.sample(); err != nil {
					c.fail(err)
					return
				}
			}
		}
	}()
	return nil
}
func (c *MacLog) fail(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.err = errors.Join(c.err, err)
	c.coverage.Modules[MacLogModule] = "failed"
	c.coverage.Missing["snapshot_failed"]++
}
func (c *MacLog) sample() error {
	end := time.Now().UTC()
	if end.Before(c.last) {
		return errors.New("macOS log host wall clock regressed")
	}
	if err := c.check(); err != nil {
		return errors.New("macOS log app process identity unavailable or changed")
	}
	raw, err := c.read(c.Scope.ProcessID, c.started, end)
	if err != nil {
		return err
	}
	if err = c.check(); err != nil {
		return errors.New("macOS log app process identity changed during snapshot")
	}
	if len(raw) > 12<<20 {
		return errors.New("macOS log snapshot exceeded decoder bound")
	}
	var batch macLogBatch
	if err = json.Unmarshal(raw, &batch); err != nil {
		return errors.New("macOS log snapshot malformed")
	}
	if batch.Error != "" {
		return errors.New("macOS OSLogStore snapshot unavailable")
	}
	if len(batch.Rows) > 4096 {
		return errors.New("macOS log snapshot exceeded row bound")
	}
	c.last = end
	return c.record(batch, end)
}
func (c *MacLog) record(batch macLogBatch, received time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if batch.Limited {
		c.coverage.Missing["snapshot_limit_observations"]++
		c.coverage.Modules[MacLogModule] = "partial"
	}
	c.coverage.Missing["oversized_entry_observations"] += batch.Oversized
	c.coverage.Missing["unsupported_entry_observations"] += batch.Unsupported
	if batch.Oversized+batch.Unsupported > 0 {
		c.coverage.Modules[MacLogModule] = "partial"
	}
	counts := map[[32]byte]int{}
	for _, raw := range batch.Rows {
		var row macLogFrame
		if json.Unmarshal(raw, &row) != nil || row.PID != c.Scope.ProcessID || (row.Kind != "log" && row.Kind != "signpost" && row.Kind != "activity") || math.IsNaN(row.Timestamp) || math.IsInf(row.Timestamp, 0) {
			return errors.New("macOS log entry scope or schema invalid")
		}
		tid, err := strconv.ParseUint(row.TID, 10, 63)
		if err != nil || tid == 0 {
			return errors.New("macOS log thread identity invalid")
		}
		if _, err = strconv.ParseUint(row.Activity, 10, 64); err != nil {
			return errors.New("macOS log activity identity invalid")
		}
		if row.Kind == "activity" {
			if _, err = strconv.ParseUint(row.ParentActivity, 10, 64); err != nil {
				return errors.New("macOS log parent activity identity invalid")
			}
		}
		if row.Kind == "signpost" {
			if _, err = strconv.ParseUint(row.Signpost, 10, 64); err != nil || row.SignpostType < 1 || row.SignpostType > 3 {
				return errors.New("macOS log signpost identity invalid")
			}
		}
		if row.Timestamp < float64(c.started.UnixNano())/1e9 || row.Timestamp > float64(received.UnixNano())/1e9 {
			return errors.New("macOS log source timestamp outside capture")
		}
		// Re-encode with UseNumber, so uint64 identifiers/payloads never pass through float64.
		var object map[string]json.RawMessage
		if len(raw) > 32768 || json.Unmarshal(raw, &object) != nil {
			return errors.New("macOS log entry bound exceeded")
		}
		canonical, err := json.Marshal(object)
		if err != nil {
			return err
		}
		hash := sha256.Sum256(canonical)
		counts[hash]++
		if counts[hash] <= c.seen[hash] {
			continue
		}
		if c.coverage.Events >= 4096 || c.bytes+len(canonical) > 8<<20 {
			c.coverage.Modules[MacLogModule] = "partial"
			c.coverage.Missing["capture_budget_exhausted"] = 1
			continue
		}
		timestamp := time.Unix(0, int64(row.Timestamp*1e9)).UTC()
		links := []evidence.Link{}
		for _, a := range c.actions {
			end := a.End
			if end.IsZero() {
				end = received
			}
			if !timestamp.Before(a.Start) && !timestamp.After(end) {
				links = append(links, evidence.Link{ActionID: a.ID, Status: "inferred", Basis: "OSLog source wall time within coordinator Cua call interval; buffering, clock error and unrelated work exclude causal proof"})
			}
		}
		data := map[string]any{"process_identity": c.Identity, "activity_id": row.Activity, "source_thread_id": row.TID, "level": row.Level, "bytes": len(canonical), "sha256": hex.EncodeToString(hash[:]), "redaction": "OSLog payload encrypted; explicit artifact permission required", "snapshot_received": received}
		if row.Kind == "signpost" {
			data["signpost_id"] = row.Signpost
			data["signpost_type"] = row.SignpostType
		}
		if row.Kind == "activity" {
			data["parent_activity_id"] = row.ParentActivity
		}
		_, err = c.Store.Append(evidence.Event{RunID: c.Scope.RunID, AccountID: c.Scope.AccountID, EnvironmentID: c.Scope.EnvironmentID, ProcessID: row.PID, ThreadID: int(tid), TargetID: strconv.Itoa(row.PID), TargetType: "macos-process", SessionID: c.Session, Kind: "macos.unified." + row.Kind, Clock: evidence.Clock{Source: "macos-oslog-NSDate", Value: row.Timestamp, Unit: "unix-seconds", Normalized: timestamp, Basis: "source host wall timestamp; clock error and delivery delay unmeasured", UncertaintyMS: -1}, Links: links, Data: data}, canonical)
		if err != nil {
			c.coverage.Dropped++
			c.coverage.Missing["evidence_append_failed"]++
			return fmt.Errorf("macOS log evidence append failed: %w", err)
		}
		c.coverage.Events++
		c.bytes += len(canonical)
		c.seen[hash] = counts[hash]
	}
	return nil
}
func (c *MacLog) BeginAction(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.actions) >= 1100 {
		c.coverage.Missing["action_interval_budget"] = 1
		return
	}
	c.actions = append(c.actions, macLogAction{ID: id, Start: time.Now().UTC()})
}
func (c *MacLog) EndAction(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := len(c.actions) - 1; i >= 0; i-- {
		if c.actions[i].ID == id {
			c.actions[i].End = time.Now().UTC()
			return
		}
	}
}
func (c *MacLog) Done() <-chan struct{} { return c.done }
func (c *MacLog) Err() error            { c.mu.Lock(); defer c.mu.Unlock(); return c.err }
func (c *MacLog) Stop() (evidence.Coverage, error) {
	c.once.Do(func() {
		if c.cancel != nil {
			c.cancel()
			<-c.done
		}
		if c.Err() == nil && c.read != nil {
			if e := c.sample(); e != nil {
				c.fail(e)
			}
		}
		c.mu.Lock()
		c.coverage.Stopped = time.Now().UTC()
		c.mu.Unlock()
	})
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.coverage, c.err
}
