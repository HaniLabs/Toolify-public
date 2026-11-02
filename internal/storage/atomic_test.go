package storage

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestStreamingReplacementCommitAndProducerFailure(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "state")
	if err := os.WriteFile(path, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	failed := errors.New("producer failed")
	committed, err := WriteStreamCommitted(path, func(w io.Writer) error {
		if _, err := io.WriteString(w, "partial replacement"); err != nil {
			return err
		}
		return failed
	})
	if committed || !errors.Is(err, failed) {
		t.Fatal(committed, err)
	}
	raw, err := os.ReadFile(path)
	if err != nil || string(raw) != "original" {
		t.Fatalf("old state lost: %q %v", raw, err)
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 1 {
		t.Fatal("temporary file leaked", entries, err)
	}
	committed, err = WriteStreamCommitted(path, func(w io.Writer) error {
		for _, part := range []string{"complete", " replacement"} {
			if _, err := io.WriteString(w, part); err != nil {
				return err
			}
		}
		return nil
	})
	if !committed || err != nil {
		t.Fatal(committed, err)
	}
	raw, err = os.ReadFile(path)
	if err != nil || string(raw) != "complete replacement" {
		t.Fatal(string(raw), err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal(info, err)
	}
}
