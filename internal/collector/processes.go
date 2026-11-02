package collector

import (
	"context"
	"errors"
	"sort"
	"sync"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

const ProcessModule = "macos-process-tree"

type processRow struct {
	PID, Parent, State int
	Identity           string
	ParentIdentity     string
	Born               int64
}
type ProcessTree struct {
	Scope    Scope
	Store    *evidence.Store
	Identity string
	Links    func() []evidence.Link
	mu       sync.Mutex
	coverage evidence.Coverage
	previous map[string]processRow
	cancel   context.CancelFunc
	done     chan struct{}
	once     sync.Once
	err      error
	action   string // native Cua action window; timing association only
}

func (c *ProcessTree) BeginAction(id string) { c.mu.Lock(); c.action = id; c.mu.Unlock() }
func (c *ProcessTree) EndAction(id string) {
	c.mu.Lock()
	if c.action == id {
		c.action = ""
	}
	c.mu.Unlock()
}
func (c *ProcessTree) Done() <-chan struct{} { return c.done }
func (c *ProcessTree) Err() error            { c.mu.Lock(); defer c.mu.Unlock(); return c.err }

var _ Collector = (*ProcessTree)(nil)

// Admission proves only sampled parent-child relationships. Parent epochs must
// precede children; a recycled PID cannot satisfy the original root binding.
func admittedProcesses(rows []processRow, root int, identity string) ([]processRow, map[string]uint64, error) {
	byPID := map[int]processRow{}
	missing := map[string]uint64{}
	for _, row := range rows {
		if _, ok := byPID[row.PID]; ok {
			return nil, missing, errors.New("ambiguous process inventory")
		}
		byPID[row.PID] = row
	}
	r, ok := byPID[root]
	if !ok || r.Identity != identity {
		return nil, missing, errors.New("bound process identity changed or disappeared")
	}
	children := map[int][]processRow{}
	for _, row := range rows {
		children[row.Parent] = append(children[row.Parent], row)
	}
	for pid := range children {
		sort.Slice(children[pid], func(i, j int) bool { return children[pid][i].PID < children[pid][j].PID })
	}
	out := []processRow{r}
	seen := map[int]bool{root: true}
	depth := map[int]int{root: 0}
	for i := 0; i < len(out); i++ {
		parent := out[i]
		for _, child := range children[parent.PID] {
			if seen[child.PID] || child.Born < parent.Born {
				missing["ambiguous_parent_epoch"]++
				continue
			}
			if depth[parent.PID] >= 4 {
				missing["descendant_depth_limit"]++
				continue
			}
			if len(out) >= 64 {
				missing["process_count_limit"]++
				continue
			}
			seen[child.PID] = true
			depth[child.PID] = depth[parent.PID] + 1
			child.ParentIdentity = parent.Identity
			out = append(out, child)
		}
	}
	return out, missing, nil
}
func (c *ProcessTree) Start(ctx context.Context) error {
	if !ProcessTreeAvailable() || c.Scope.ProcessID <= 1 || c.Identity == "" || c.Store == nil {
		return errors.New("host process collection requires a bound macOS process")
	}
	c.coverage = evidence.Coverage{Collector: ProcessModule, Started: time.Now().UTC(), Modules: map[string]string{ProcessModule: "enabled"}, Missing: map[string]uint64{}, Limitations: []string{"macOS current-user kernel inventory sampled once per second; root PID and kernel birth identity rechecked", "at most 64 observed processes across four descendant levels per sample and 4096 events per capture", "short-lived, detached/reparented, other-user and unsampled processes may be absent; omission counts are observations, not unique missing processes", "sampled parentage is observed; action proximity is inferred; no per-request renderer attribution, IPC, syscalls or internal functions", "process state codes and birth identities only; no command lines, environment, filenames, memory contents or network payloads", "absence from an admitted sample does not prove process exit; collector stops before capture session closure; shared native applications are preserved"}}
	c.previous = map[string]processRow{}
	if err := c.sample(); err != nil {
		c.err = err
		c.coverage.Modules[ProcessModule] = "failed"
		c.coverage.Missing["inventory_failed"]++
		return err
	}
	child, cancel := context.WithCancel(ctx)
	c.cancel = cancel
	c.done = make(chan struct{})
	go func() {
		defer close(c.done)
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for {
			select {
			case <-child.Done():
				return
			case <-tick.C:
				if err := c.sample(); err != nil {
					c.mu.Lock()
					c.err = err
					c.coverage.Modules[ProcessModule] = "failed"
					c.coverage.Missing["inventory_failed"]++
					c.mu.Unlock()
					return
				}
				c.mu.Lock()
				full := c.coverage.Events >= 4096
				c.mu.Unlock()
				if full {
					return
				}
			}
		}
	}()
	return nil
}
func (c *ProcessTree) sample() error {
	start := time.Now().UTC()
	rows, err := processInventory(c.Scope.ProcessID, c.Identity)
	end := time.Now().UTC()
	if err != nil {
		return err
	}
	return c.recordSample(rows, start, end)
}
func (c *ProcessTree) recordSample(rows []processRow, start, end time.Time) error {
	admitted, missing, err := admittedProcesses(rows, c.Scope.ProcessID, c.Identity)
	if err != nil {
		return err
	}
	var links []evidence.Link
	c.mu.Lock()
	if c.action != "" {
		links = append(links, evidence.Link{ActionID: c.action, Basis: "kernel inventory metadata associated during native Cua action window; timing only", Status: "inferred"})
	}
	c.mu.Unlock()
	if c.Links != nil {
		for _, link := range c.Links() {
			link.Basis = "kernel inventory metadata associated during action window; timing only"
			link.Status = "inferred"
			links = append(links, link)
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, v := range missing {
		c.coverage.Missing[k] += v
		c.coverage.Modules[ProcessModule] = "partial"
	}
	current := map[string]processRow{}
	for _, row := range admitted {
		current[row.Identity] = row
	}
	record := func(row processRow, kind string) error {
		if c.coverage.Events >= 4096 {
			c.coverage.Missing["event_budget_exhausted"] = 1
			c.coverage.Modules[ProcessModule] = "partial"
			return nil
		}

		_, err := c.Store.Append(evidence.Event{RunID: c.Scope.RunID, AccountID: c.Scope.AccountID, EnvironmentID: c.Scope.EnvironmentID, ProcessID: row.PID, Kind: kind, Links: links, Clock: evidence.Clock{Source: "host-wall", Value: float64(start.UnixNano()) / 1e9, Unit: "unix-seconds", Normalized: start, Basis: "kernel inventory collection interval; no kernel event timestamp", UncertaintyMS: float64(end.Sub(start)) / float64(time.Millisecond)}, Data: map[string]any{"process_identity": row.Identity, "parent_pid": row.Parent, "parent_identity": row.ParentIdentity, "root_pid": c.Scope.ProcessID, "root_identity": c.Identity, "kernel_state": row.State, "sample_started": start, "sample_ended": end, "relationship": "last observed sampled parentage; no request causality"}}, nil)
		if err != nil {
			c.coverage.Missing["store_error"]++
			return err
		}
		c.coverage.Events++
		return nil
	}
	for _, row := range admitted {
		if err := record(row, "host.process.sample"); err != nil {
			return err
		}
	}
	for id, row := range c.previous {
		if _, exists := current[id]; !exists {
			if err := record(row, "host.process.absent"); err != nil {
				return err
			}
		}
	}
	c.previous = current
	if c.coverage.Events >= 4096 {
		c.coverage.Modules[ProcessModule] = "partial"
		c.coverage.Missing["event_budget_exhausted"] = 1
	}
	return nil
}
func (c *ProcessTree) Stop() (evidence.Coverage, error) {
	c.once.Do(func() {
		if c.cancel != nil {
			c.cancel()
			<-c.done
		}
		c.mu.Lock()
		c.coverage.Stopped = time.Now().UTC()
		c.mu.Unlock()
	})
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.coverage, c.err
}
