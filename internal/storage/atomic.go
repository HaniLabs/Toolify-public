// Package storage provides private atomic state replacement.
package storage

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
)

func WriteJSON(path string, value any) error {
	b, e := json.MarshalIndent(value, "", "  ")
	if e != nil {
		return e
	}
	return Write(path, b)
}
func Write(path string, b []byte) error {
	_, err := WriteCommitted(path, b)
	return err
}

// WriteCommitted reports whether rename installed the new file, even when the
// subsequent directory sync fails. Callers can keep memory aligned with disk
// while still reporting the durability error to the client.
func WriteCommitted(path string, b []byte) (committed bool, err error) {
	return WriteStreamCommitted(path, func(w io.Writer) error { _, err := w.Write(b); return err })
}

// WriteStreamCommitted bounds producer memory while retaining the same rename
// and directory-sync acknowledgement contract as WriteCommitted.
func WriteStreamCommitted(path string, write func(io.Writer) error) (committed bool, err error) {
	f, e := os.CreateTemp(filepath.Dir(path), ".state-*")
	if e != nil {
		return false, e
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if e = f.Chmod(0600); e != nil {
		f.Close()
		return false, e
	}
	if e = write(f); e != nil {
		f.Close()
		return false, e
	}
	if e = f.Sync(); e != nil {
		f.Close()
		return false, e
	}
	if e = f.Close(); e != nil {
		return false, e
	}
	if e = os.Rename(tmp, path); e != nil {
		return false, e
	}
	dir, e := os.Open(filepath.Dir(path))
	if e != nil {
		return true, e
	}
	defer dir.Close()
	return true, dir.Sync()
}
