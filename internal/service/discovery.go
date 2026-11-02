package service

import (
	"encoding/json"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/operation"
)

// Discovery only consumes ordinary redacted evidence. Each kind is paginated;
// byte/event bounds include bodies, unlike the earlier request-only reader.
func (s *Service) discoverOperations(account, run string) (map[string]any, error) {
	rows := []evidence.Event{}
	bytes := 0
	truncated := false
	const byteLimit = 8 << 20
	const eventLimit = 6000
outer:
	for _, kind := range []string{"Network.requestWillBeSent", "Network.responseReceived", "Network.body"} {
		var after uint64
		count := 0
		for {
			page, err := s.Evidence.Search(account, evidence.Query{RunID: run, Kind: kind, After: after, Limit: 10})
			if err != nil {
				return nil, err
			}
			for _, row := range page {
				raw, _ := json.Marshal(row)
				if count >= 2000 {
					truncated = true
					continue outer
				}
				if len(rows) >= eventLimit || bytes+len(raw) > byteLimit {
					truncated = true
					break outer
				}
				rows = append(rows, row)
				bytes += len(raw)
				count++
				after = row.Sequence
			}
			if len(page) < 10 {
				break
			}
		}
	}
	result := operation.Analyze(rows)
	s.mu.Lock()
	capture, ok := s.state.Captures[run]
	s.mu.Unlock()
	live := ok && capture.AccountID == account && activeCapture(capture.State)
	captureState := "unavailable"
	var coverage *evidence.Coverage
	if ok && capture.AccountID == account {
		captureState = capture.State
		coverage = capture.Coverage
	}
	return map[string]any{"candidates": result.Candidates, "dependency_candidates": result.Dependencies, "request_limit": 2000, "event_limit": eventLimit, "byte_limit": byteLimit, "events_analyzed": len(rows), "bytes_analyzed": bytes, "truncated": truncated || result.Truncated, "omitted": result.Omitted, "limitations": result.Limitations, "capture_active": live, "capture_state": captureState, "capture_coverage": coverage, "consistency": "bounded best-effort view; stop capture to include pending response-body extraction"}, nil
}
