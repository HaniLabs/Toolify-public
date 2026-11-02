package evidence

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/storage"
)

type journalRecord struct {
	Offset int64
	Length int
	Digest [32]byte
}

// Keep the newline in each token so offsets and fingerprints cover exact bytes,
// including legacy CRLF lines. Uncommitted tails are handled before this scan.
func journalLines(data []byte, atEOF bool) (int, []byte, error) {
	if i := bytes.IndexByte(data, '\n'); i >= 0 {
		return i + 1, data[:i+1], nil
	}
	if atEOF && len(data) > 0 {
		return 0, nil, errors.New("unterminated committed journal line")
	}
	return 0, nil, nil
}
func (s *Store) remember(v Event, line []byte) {
	v.Data = nil
	s.events = append(s.events, v)
	s.records = append(s.records, journalRecord{s.journalSize, len(line), sha256.Sum256(line)})
	s.journalSize += int64(len(line))
	s.indexEvent(len(s.events) - 1)
}
func (s *Store) openJournal() (*os.File, error) {
	f, err := os.Open(filepath.Join(s.root, "events.jsonl"))
	if os.IsNotExist(err) && s.journalSize == 0 {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err == nil && info.Size() != s.journalSize {
		err = errors.New("evidence journal size changed; restart recovery required")
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}
func (s *Store) readEvent(f *os.File, pos int) (Event, error) {
	var event Event
	if pos < 0 || pos >= len(s.records) {
		return event, errors.New("evidence journal index unavailable")
	}
	record := s.records[pos]
	raw := make([]byte, record.Length)
	if _, err := f.ReadAt(raw, record.Offset); err != nil {
		return event, fmt.Errorf("evidence journal read failed: %w", err)
	}
	if sha256.Sum256(raw) != record.Digest {
		return event, errors.New("evidence journal record changed since validation")
	}
	if err := json.Unmarshal(raw, &event); err != nil {
		return event, fmt.Errorf("evidence journal decode failed: %w", err)
	}
	return event, nil
}

// Stream one checked record at a time into a private replacement. Headers and
// offsets switch only after rename; sync failure still reports an error after
// aligning the live index with the committed file. Raw GC happens afterwards.
func (s *Store) rewriteJournal(transform func(Event) (Event, bool)) error {
	var source *os.File
	var err error
	if len(s.records) > 0 {
		source, err = s.openJournal()
		if err != nil {
			return err
		}
		defer source.Close()
	} else if info, e := os.Stat(filepath.Join(s.root, "events.jsonl")); e == nil && info.Size() != 0 {
		return errors.New("unexpected evidence journal bytes")
	} else if e != nil && !os.IsNotExist(e) {
		return e
	}
	next := &Store{}
	committed, err := storage.WriteStreamCommitted(filepath.Join(s.root, "events.jsonl"), func(w io.Writer) error {
		for pos := range s.events {
			v, e := s.readEvent(source, pos)
			if e != nil {
				return e
			}
			v, keep := transform(v)
			if !keep {
				continue
			}
			raw, e := json.Marshal(v)
			if e != nil {
				return e
			}
			if len(raw) > 4<<20 {
				return errors.New("rewritten evidence event exceeds limit")
			}
			line := append(raw, '\n')
			if _, e = w.Write(line); e != nil {
				return e
			}
			next.remember(v, line)
		}
		return nil
	})
	if committed {
		s.events = next.events
		s.records = next.records
		s.journalSize = next.journalSize
		s.index = next.index
	}
	return err
}

// Find reads one exact account/run event without deserializing unrelated data.
func (s *Store) Find(account, run, id string) (Event, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var empty Event
	f, err := s.openJournal()
	if err != nil {
		return empty, false, err
	}
	if f != nil {
		defer f.Close()
	}
	selected := -1
	for _, pos := range s.index[indexKey{account, "event", id}] {
		if s.events[pos].RunID != run {
			continue
		}
		if selected >= 0 {
			return empty, false, errors.New("ambiguous evidence event reference")
		}
		selected = pos
	}
	if selected < 0 {
		return empty, false, nil
	}
	v, err := s.readEvent(f, selected)
	return v, err == nil, err
}
