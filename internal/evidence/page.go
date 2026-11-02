package evidence

import (
	"context"
	"encoding/json"
	"errors"
)

// Leave room for bounded coverage and the API envelope inside Remote's 8 MiB response cap.
const SearchPageBytes = 7 << 20
const SearchPageCandidates = 4096
const SearchPageReadBytes = 32 << 20

type Pagination struct {
	JournalReadBytes    int    `json:"journal_read_bytes"`
	MaxJournalReadBytes int    `json:"max_journal_read_bytes"`
	NextAfter           uint64 `json:"next_after"`
	HasMore             bool   `json:"has_more"`
	StopReason          string `json:"stop_reason"`
	Scanned             int    `json:"scanned_candidates"`
	Returned            int    `json:"returned_events"`
	EventBytes          int    `json:"event_bytes"`
	MaxEventBytes       int    `json:"max_event_bytes"`
	MaxCandidates       int    `json:"max_scanned_candidates"`
	Limit               int    `json:"limit"`
}
type Page struct {
	Events     []Event    `json:"events"`
	Pagination Pagination `json:"pagination"`
}

// SearchPage bounds public query work and JSON event bytes independently of the
// requested event count. NextAfter consumes nonmatches, including empty pages.
// A byte-deferred match is never consumed. HasMore describes remaining candidate
// positions, not a promise of another matching event or a frozen journal view.
func (s *Store) SearchPage(ctx context.Context, account string, q Query) (Page, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	limit := q.Limit
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	page := Page{Events: []Event{}, Pagination: Pagination{NextAfter: q.After, StopReason: "exhausted", EventBytes: 2, MaxEventBytes: SearchPageBytes, MaxCandidates: SearchPageCandidates, MaxJournalReadBytes: SearchPageReadBytes, Limit: limit}}
	p := &page.Pagination
	candidates := s.candidates(account, q)
	f, err := s.openJournal()
	if err != nil {
		return Page{}, err
	}
	if f != nil {
		defer f.Close()
	}
	for i, pos := range candidates {
		if err := ctx.Err(); err != nil {
			return Page{}, err
		}
		if p.Scanned == SearchPageCandidates {
			p.HasMore = true
			p.StopReason = "scan_limit"
			break
		}
		p.Scanned++
		header := s.events[pos]
		if !matchesHeader(header, account, q) {
			p.NextAfter = header.Sequence
			continue
		}
		length := s.records[pos].Length
		if p.JournalReadBytes+length > SearchPageReadBytes {
			p.HasMore = true
			p.StopReason = "read_limit"
			break
		}
		v, err := s.readEvent(f, pos)
		if err != nil {
			return Page{}, err
		}
		p.JournalReadBytes += length
		if !matches(v, account, q) {
			p.NextAfter = v.Sequence
			continue
		}
		raw, err := json.Marshal(v)
		if err != nil {
			return Page{}, err
		}
		size := len(raw)
		if len(page.Events) > 0 {
			size++
		}
		if p.EventBytes+size > SearchPageBytes {
			if len(page.Events) == 0 {
				return Page{}, errors.New("evidence event exceeds public page byte budget")
			}
			p.HasMore = true
			p.StopReason = "byte_limit"
			break
		}
		// readEvent decoded private caller-owned values from checked disk bytes.
		page.Events = append(page.Events, v)
		p.NextAfter = v.Sequence
		p.EventBytes += size
		if len(page.Events) == limit {
			if i+1 < len(candidates) {
				p.HasMore = true
				p.StopReason = "event_limit"
			}
			break
		}
	}
	if err := ctx.Err(); err != nil {
		return Page{}, err
	}
	p.Returned = len(page.Events)
	return page, nil
}
