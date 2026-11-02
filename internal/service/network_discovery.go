package service

import (
	"context"
	"errors"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/operation"
)

func (s *Service) discoverNetworkOperations(ctx context.Context, account, run string) (any, error) {
	record, e := s.captureRecord(account, run)
	if e != nil {
		return nil, e
	}
	rows := []operation.ProxyObservation{}
	size := 0
	inspected := 0
	omitted := map[string]int{}
	var after uint64
read:
	for {
		if e := ctx.Err(); e != nil {
			return nil, e
		}
		page, err := s.Evidence.Search(account, evidence.Query{RunID: run, Kind: "network.http.flow", After: after, Limit: 10})
		if err != nil {
			return nil, err
		}
		for _, event := range page {
			after = event.Sequence
			if inspected >= 256 {
				omitted["flow read budget"]++
				break read
			}
			inspected++
			if event.Artifact == "" {
				omitted["original unavailable"]++
				continue
			}
			raw, e := s.Evidence.Raw(account, run, event.Artifact)
			if e != nil {
				omitted["original unavailable"]++
				continue
			}
			if size+len(raw) > 8<<20 {
				omitted["original read byte budget"]++
				break read
			}
			size += len(raw)
			rows = append(rows, operation.ProxyObservation{Event: event, Raw: raw})
		}
		if len(page) < 10 {
			break
		}
	}
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	result := operation.AnalyzeProxy(rows)
	for k, v := range omitted {
		result.Omitted[k] += v
		result.Truncated = true
	}
	if record.AccountID != account {
		return nil, errors.New("capture unavailable")
	}
	return map[string]any{"analysis": result, "flows_inspected": inspected, "flows_read": len(rows), "original_bytes_read": size, "flow_limit": 256, "byte_limit": 8 << 20, "capture_state": record.State, "capture_active": activeCapture(record.State), "capture_coverage": record.Coverage, "consistency": "bounded best-effort view; stop capture to drain pending flow evidence; unknown app/device/process attribution"}, nil
}
