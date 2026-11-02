package service

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/operation"
)

// Read each completed capture independently. Budgets are per run, so the first
// run cannot consume the entire comparison and hide every later observation.
func (s *Service) compareOperations(ctx context.Context, a Account, env Environment, args map[string]any) (any, error) {
	var runs []string
	if decode(args["run_ids"], &runs) != nil || len(runs) < 2 || len(runs) > 4 || env.Kind != "browser" {
		return nil, errors.New("run_ids requires two to four distinct completed browser captures")
	}
	seen := map[string]bool{}
	contexts := []map[string]any{}
	s.mu.Lock()
	for _, run := range runs {
		c, ok := s.state.Captures[run]
		if !evidence.ValidID(run) || seen[run] || !ok || c.AccountID != a.ID || c.EnvironmentID != env.ID || c.State != "completed" || c.cleanupUnresolved() {
			s.mu.Unlock()
			return nil, errors.New("comparison requires distinct completed captures in this account and environment")
		}
		seen[run] = true
		item := map[string]any{"run_id": run, "state": c.State, "started": c.Started, "ended": c.Ended, "coverage_status": "unavailable"}
		if c.Coverage != nil {
			raw, err := json.Marshal(c.Coverage)
			if err != nil {
				s.mu.Unlock()
				return nil, err
			}
			if len(raw) <= searchCoverageBytes {
				var detached any
				if err = json.Unmarshal(raw, &detached); err != nil {
					s.mu.Unlock()
					return nil, err
				}
				item["coverage"] = detached
				item["coverage_status"] = "reported"
			} else {
				item["coverage_status"] = "omitted_size_limit"
			}
		}
		contexts = append(contexts, item)
	}
	s.mu.Unlock()
	samples := []operation.Sample{}
	truncated := false
	const byteLimit = 2 << 20
	for i, run := range runs {
		rows := []evidence.Event{}
		bytes := 0
		limited := false
	outer:
		for _, kind := range []string{"Network.requestWillBeSent", "Network.responseReceived", "Network.body"} {
			after := uint64(0)
			count := 0
			for {
				page, err := s.Evidence.SearchPage(ctx, a.ID, evidence.Query{RunID: run, Kind: kind, After: after, Limit: 10})
				if err != nil {
					return nil, err
				}
				for _, e := range page.Events {
					if e.EnvironmentID != env.ID {
						return nil, errors.New("comparison evidence environment mismatch")
					}
					raw, err := json.Marshal(e)
					if err != nil {
						return nil, err
					}
					if count >= 500 {
						limited = true
						continue outer
					}
					if len(rows) >= 1500 || bytes+len(raw) > byteLimit {
						limited = true
						break outer
					}
					rows = append(rows, e)
					bytes += len(raw)
					count++
				}
				if !page.Pagination.HasMore {
					break
				}
				after = page.Pagination.NextAfter
			}
		}
		contexts[i]["events_analyzed"] = len(rows)
		contexts[i]["bytes_analyzed"] = bytes
		contexts[i]["read_truncated"] = limited
		samples = append(samples, operation.Sample{RunID: run, Events: rows})
		truncated = truncated || limited
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	comparison, err := operation.CompareSamples(samples)
	if err != nil {
		return nil, err
	}
	for i, run := range runs {
		analysis := comparison.Analyses[run]
		contexts[i]["analysis_omitted"] = analysis.Omitted
		contexts[i]["analysis_truncated"] = analysis.Truncated
		truncated = truncated || analysis.Truncated
	}
	if err = comparison.CheckSize(); err != nil {
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	return map[string]any{"comparison": comparison, "runs": contexts, "truncated": truncated || len(comparison.Omitted) > 0, "per_run_event_limit": 1500, "per_kind_event_limit": 500, "per_run_byte_limit": byteLimit, "max_runs": 4, "consistency": "Completed captures read separately; concurrent evidence deletion can remove observations. Coverage and sampled absence do not establish completeness."}, nil
}
