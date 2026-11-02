package service

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func generatedStateWithProfile(value []byte) []byte {
	before := []byte(`{"environments":{"fixture":{"id":"fixture","kind":"browser","profile":"`)
	after := []byte(`"}},"accounts":{},"jobs":{}}`)
	return append(append(before, value...), after...)
}

func TestStartupRefusesMalformedStateBeforeEvidenceOrSave(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value []byte
	}{
		{"invalid UTF-8", []byte{'x', 0xff}},
		{"unpaired high surrogate", []byte(`x\ud800`)},
		{"unpaired low surrogate", []byte(`x\udc00`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			statePath := filepath.Join(root, "state.json")
			original := generatedStateWithProfile(tc.value)
			if err := os.WriteFile(statePath, original, 0600); err != nil {
				t.Fatal(err)
			}
			evidenceDir := filepath.Join(root, "evidence")
			if err := os.Mkdir(evidenceDir, 0700); err != nil {
				t.Fatal(err)
			}
			sentinel := filepath.Join(evidenceDir, "sentinel")
			if err := os.WriteFile(sentinel, []byte("generated fixture"), 0600); err != nil {
				t.Fatal(err)
			}
			// A second identical refusal also proves the state lock was released.
			for attempt := 0; attempt < 2; attempt++ {
				s, err := New(root, "missing-go", "missing-cua")
				if s != nil {
					s.Close()
					t.Fatal("malformed state unexpectedly started")
				}
				if err == nil || !strings.Contains(err.Error(), "state.json contains invalid JSON string encoding") {
					t.Fatalf("malformed state or lock error: %v", err)
				}
			}
			after, err := os.ReadFile(statePath)
			if err != nil || !bytes.Equal(after, original) {
				t.Fatalf("state bytes changed after refusal: %v", err)
			}
			info, err := os.Stat(statePath)
			if err != nil || info.Mode().Perm() != 0600 {
				t.Fatalf("state permissions changed after refusal: %v", err)
			}
			entries, err := os.ReadDir(evidenceDir)
			if err != nil || len(entries) != 1 || entries[0].Name() != "sentinel" {
				t.Fatalf("evidence initialized before state refusal: %v", err)
			}
			content, err := os.ReadFile(sentinel)
			if err != nil || string(content) != "generated fixture" {
				t.Fatalf("existing evidence changed after refusal: %v", err)
			}
		})
	}
}

func TestStartupAcceptsValidUnicodeState(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value []byte
		want  string
	}{
		{"ordinary ASCII", []byte("generated"), "generated"},
		{"surrogate pair", []byte(`\ud83d\ude00`), "😀"},
		{"literal replacement character", []byte("�"), "�"},
		{"escaped replacement character", []byte(`\ufffd`), "�"},
		{"escaped literal backslash", []byte(`\\ud800`), `\ud800`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.WriteFile(filepath.Join(root, "state.json"), generatedStateWithProfile(tc.value), 0600); err != nil {
				t.Fatal(err)
			}
			s, err := New(root, "missing-go", "missing-cua")
			if err != nil {
				t.Fatalf("valid state refused: %v", err)
			}
			defer s.Close()
			if got := s.state.Environments["fixture"].Profile; got != tc.want {
				t.Fatalf("decoded profile %q, want %q", got, tc.want)
			}
		})
	}
}
