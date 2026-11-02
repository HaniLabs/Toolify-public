package evidence

import (
	"sort"
	"strconv"
)

// The journal remains authoritative. Postings contain positions in events and
// are rebuilt after load/rewrite; they never contain credentials or raw bytes.
// Every posting includes the account, even when identifiers overlap across runs.
type indexKey struct{ account, field, value string }

func (s *Store) indexEvent(pos int) {
	if s.index == nil {
		s.index = map[indexKey][]int{}
	}
	v := s.events[pos]
	add := func(field, value string) {
		key := indexKey{v.AccountID, field, value}
		s.index[key] = append(s.index[key], pos)
	}
	add("account", "")
	add("event", v.ID)
	for field, value := range map[string]string{"run": v.RunID, "kind": v.Kind, "request": v.RequestID, "target": v.TargetID, "session": v.SessionID, "resource": v.Artifact} {
		if value != "" {
			add(field, value)
		}
	}
	if v.ProcessID != 0 {
		add("process", strconv.Itoa(v.ProcessID))
	}
	seen := map[string]bool{}
	for _, link := range v.Links {
		if link.ActionID != "" && !seen[link.ActionID] {
			add("action", link.ActionID)
			seen[link.ActionID] = true
		}
	}
}

func (s *Store) rebuildIndex() {
	s.index = map[indexKey][]int{}
	for pos := range s.events {
		s.indexEvent(pos)
	}
}

// Select the smallest applicable posting suffix after the cursor. Exact filters
// are still checked against the event; URL substring matching remains a scan of
// this account-scoped candidate set rather than a global full-text index.
func (s *Store) candidates(account string, q Query) []int {
	keys := []indexKey{{account, "account", ""}}
	for field, value := range map[string]string{"run": q.RunID, "kind": q.Kind, "request": q.RequestID, "target": q.TargetID, "session": q.SessionID, "resource": q.Resource, "action": q.ActionID} {
		if value != "" {
			keys = append(keys, indexKey{account, field, value})
		}
	}
	if q.ProcessID != 0 {
		keys = append(keys, indexKey{account, "process", strconv.Itoa(q.ProcessID)})
	}
	var best []int
	for i, key := range keys {
		posting := s.index[key]
		start := sort.Search(len(posting), func(i int) bool { return s.events[posting[i]].Sequence > q.After })
		posting = posting[start:]
		if len(posting) == 0 {
			return nil
		}
		if i == 0 || len(posting) < len(best) {
			best = posting
		}
	}
	return best
}
