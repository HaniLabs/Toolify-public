package evidence

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/storage"
)

// A newline is the journal commit boundary. Only a final unterminated append may
// be recovered automatically; corruption in a committed line fails closed.
func journalTail(f *os.File) (int64, []byte, error) {
	info, e := f.Stat()
	if e != nil {
		return 0, nil, e
	}
	size := info.Size()
	if size == 0 {
		return 0, nil, nil
	}
	last := make([]byte, 1)
	if _, e = f.ReadAt(last, size-1); e != nil {
		return 0, nil, e
	}
	if last[0] == '\n' {
		return size, nil, nil
	}
	start := size - (4 << 20)
	if start < 0 {
		start = 0
	}
	chunk, e := io.ReadAll(io.NewSectionReader(f, start, size-start))
	if e != nil {
		return 0, nil, e
	}
	i := bytes.LastIndexByte(chunk, '\n')
	if i < 0 && start > 0 {
		return 0, nil, errors.New("unterminated journal entry exceeds recovery limit")
	}
	offset := start + int64(i+1)
	return offset, chunk[i+1:], nil
}
func (s *Store) quarantineTail(f *os.File, offset int64, tail []byte) error {
	id := ID()
	dir := filepath.Join(s.root, "quarantine")
	if e := os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	sealed, err := s.seal(tail, []byte("journal-tail:"+id))
	if err != nil {
		return err
	}
	if e := storage.Write(filepath.Join(dir, id), sealed); e != nil {
		return e
	}
	meta := map[string]any{"id": id, "bytes": len(tail), "committed_bytes": offset, "recovered_at": time.Now().UTC(), "reason": "unterminated final journal append; encrypted tail retained for owner inspection", "encryption_aad": "journal-tail:" + id}
	if e := storage.WriteJSON(filepath.Join(dir, id+".json"), meta); e != nil {
		return e
	}
	if e := f.Truncate(offset); e != nil {
		return e
	}
	return f.Sync()
}
