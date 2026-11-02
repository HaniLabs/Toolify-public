package service

import (
	"context"
	"encoding/json"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

const searchCoverageRuns = 8
const searchCoverageBytes = 16 << 10

// Search results and terminal capture state are separate snapshots: a capture
// can finish between them. Report that explicitly instead of claiming atomic
// capture completeness from a filtered event page.
func (s *Service) searchEvidence(ctx context.Context, account string, q evidence.Query) (any, error) {
	page, err := s.Evidence.SearchPage(ctx, account, q)
	if err != nil {
		return nil, err
	}
	events := page.Events
	runs := []string{}
	seen := map[string]bool{}
	add := func(run string) {
		if run != "" && !seen[run] {
			runs = append(runs, run)
			seen[run] = true
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// A known same-account run retains context even when the event filter or
	// cursor returns an empty page. Unknown and foreign run IDs reveal nothing.
	if r, ok := s.state.Captures[q.RunID]; ok && r.AccountID == account {
		add(q.RunID)
	}
	for _, event := range events {
		add(event.RunID)
	}
	contexts := []map[string]any{}
	for _, run := range runs {
		if len(contexts) >= searchCoverageRuns {
			break
		}
		entry := map[string]any{"run_id": run, "state": "unknown", "status": "unavailable", "coverage_query": map[string]any{"run_id": run, "kind": "capture.coverage", "limit": 1}}
		if r, ok := s.state.Captures[run]; ok && r.AccountID == account {
			entry["state"] = r.State
			if r.Coverage == nil {
				if r.State == "starting" || r.State == "running" || r.State == "stopping" {
					entry["status"] = "pending"
				}
			} else {
				b, err := json.Marshal(r.Coverage)
				if err == nil && len(b) <= searchCoverageBytes {
					// A detached JSON view cannot mutate stored coverage or disclose
					// private ownership/controller details from the capture record.
					var coverage any
					if json.Unmarshal(b, &coverage) == nil {
						entry["coverage"] = coverage
						entry["status"] = "reported"
					}
				} else if err == nil {
					entry["status"] = "omitted_size_limit"
					entry["coverage_bytes"] = len(b)
					entry["event_count"] = r.Coverage.Events
					entry["dropped_count"] = r.Coverage.Dropped
				}
			}
		}
		contexts = append(contexts, entry)
	}
	return map[string]any{
		"events": events, "limit_max": 200, "pagination": page.Pagination,
		"raw_access":       "excluded from search; screenshot/source retrieval requires explicit evidence.artifact permission",
		"coverage":         "run_coverage reports bounded capture context; pending or unavailable is not zero loss; query capture.coverage for full terminal details",
		"run_coverage":     contexts,
		"coverage_context": map[string]any{"as_of": time.Now().UTC(), "run_limit": searchCoverageRuns, "bytes_per_run": searchCoverageBytes, "omitted_runs": len(runs) - len(contexts), "scope": "requested same-account run and distinct runs on this event page; capture state sampled after events; filter run_id for omitted context"},
	}, nil
}
