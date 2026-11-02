package evidence

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/storage"
)

type RunInfo struct {
	RunID     string    `json:"run_id"`
	AccountID string    `json:"account_id"`
	LastEvent time.Time `json:"last_event"`
	Events    int       `json:"events"`
}

func (s *Store) Runs(account string) []RunInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	byID := map[string]RunInfo{}
	for _, pos := range s.candidates(account, Query{}) {
		v := s.events[pos]
		if v.AccountID != account {
			continue
		}
		r := byID[v.RunID]
		r.RunID = v.RunID
		r.AccountID = account
		r.Events++
		if v.Received.After(r.LastEvent) {
			r.LastEvent = v.Received
		}
		byID[v.RunID] = r
	}
	out := []RunInfo{}
	for _, r := range byID {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RunID < out[j].RunID })
	return out
}

var artifactName = regexp.MustCompile(`^[a-f0-9]{64}-[a-f0-9]{32}$`)

func (s *Store) gcLocked() error {
	refs := map[string]bool{}
	for _, v := range s.events {
		if v.Artifact != "" {
			refs[v.Artifact] = true
		}
	}
	entries, e := os.ReadDir(filepath.Join(s.root, "raw"))
	if e != nil {
		return e
	}
	for _, entry := range entries {
		if !artifactName.MatchString(entry.Name()) || refs[entry.Name()] {
			continue
		}
		if entry.IsDir() {
			return errors.New("unexpected directory in artifact store")
		}
		if e = os.Remove(filepath.Join(s.root, "raw", entry.Name())); e != nil && !os.IsNotExist(e) {
			return e
		}
	}
	return nil
}
func (s *Store) readSequence() error {
	b, e := os.ReadFile(filepath.Join(s.root, "sequence.json"))
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil {
		return e
	}
	var high uint64
	if e = json.Unmarshal(b, &high); e != nil {
		return e
	}
	if high > s.seq {
		s.seq = high
	}
	return nil
}
func (s *Store) writeSequence() error {
	return storage.WriteJSON(filepath.Join(s.root, "sequence.json"), s.seq)
}

// ForgetHandoffs erases every executable session handoff for this account while
// preserving its redacted event and provenance. Other captured raw evidence and
// browser profile data remain subject to their separate deletion policies.
func (s *Store) ForgetHandoffs(account string) error {
	return s.ForgetHandoffsExcept(account, "")
}

// Keep only the current committed handoff during credential replacement.
func (s *Store) ForgetHandoffsExcept(account, keepArtifact string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.rewriteJournal(func(v Event) (Event, bool) {
		if v.AccountID == account && v.Kind == "auth.handoff" && v.Artifact != "" && v.Artifact != keepArtifact {
			v.Artifact = ""
			if v.Data == nil {
				v.Data = map[string]any{}
			}
			v.Data["protected_material_deleted"] = true
		}
		return v, true
	}); err != nil {
		return err
	}
	return s.gcLocked()
}
