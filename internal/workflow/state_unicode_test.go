package workflow

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// generatedVersion creates a real version with a synthetic binary and two
// matching validation records. It never opens the user's workflow state.
func generatedVersion(t *testing.T) (*Manager, Version, string) {
	t.Helper()
	m := &Manager{Root: t.TempDir(), Go: "missing-go"}
	v, err := m.Create(Spec{
		Name: "fixture", AccountID: "fixture", Description: "unicode-marker",
		Mode: "http", ReadOnly: true, TimeoutSeconds: 5,
		Evidence: []string{"discovery/event"}, AllowedOrigins: []string{"https://example.invalid"},
		Source: "package main\nfunc main(){}",
	})
	if err != nil {
		t.Fatal(err)
	}
	dir, err := m.dir(v.ID)
	if err != nil {
		t.Fatal(err)
	}
	binary := []byte("generated-test-binary")
	if err := os.WriteFile(filepath.Join(dir, "program"), binary, 0700); err != nil {
		t.Fatal(err)
	}
	v.Built, v.Validated, v.BinarySHA256 = true, true, hash(binary)
	v.Validation = []Validation{
		{Input: []byte(`{}`), Expected: []byte(`1`), Actual: []byte(`1`), Match: true, At: time.Now().UTC()},
		{Input: []byte(`{"x":1}`), Expected: []byte(`1`), Actual: []byte(`1`), Match: true, At: time.Now().UTC()},
	}
	if err := m.save(v); err != nil {
		t.Fatal(err)
	}
	return m, v, filepath.Join(dir, "version.json")
}

func replaceDescription(t *testing.T, path string, encoded []byte) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	marker := []byte(`"description": "unicode-marker"`)
	if bytes.Count(raw, marker) != 1 {
		t.Fatal("generated description marker missing or duplicated")
	}
	value := append([]byte(`"description": "`), encoded...)
	value = append(value, '"')
	raw = bytes.Replace(raw, marker, value, 1)
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestMalformedVersionMetadataCannotBeReadOrRewritten(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value []byte
	}{
		{"invalid UTF-8", []byte{'x', 0xff}},
		{"unpaired high surrogate", []byte(`x\ud800`)},
		{"unpaired low surrogate", []byte(`x\udc00`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, v, path := generatedVersion(t)
			original := replaceDescription(t, path, tc.value)
			checks := []struct {
				name string
				run  func() error
			}{
				{"get", func() error { _, err := m.Get(v.ID); return err }},
				{"build", func() error { _, err := m.Build(context.Background(), v.ID); return err }},
				{"seal", func() error { _, err := m.Seal(v.ID); return err }},
			}
			for _, check := range checks {
				if err := check.run(); err == nil || !strings.Contains(err.Error(), "invalid JSON string encoding") {
					t.Fatalf("%s did not refuse malformed metadata: %v", check.name, err)
				}
				after, err := os.ReadFile(path)
				if err != nil || !bytes.Equal(after, original) {
					t.Fatalf("%s changed saved version bytes: %v", check.name, err)
				}
				info, err := os.Stat(path)
				if err != nil || info.Mode().Perm() != 0600 {
					t.Fatalf("%s changed saved version permissions: %v", check.name, err)
				}
			}
		})
	}
}

func TestValidVersionUnicodeRemainsReadableAndSealable(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value []byte
		want  string
	}{
		{"surrogate pair", []byte(`\ud83d\ude00`), "😀"},
		{"replacement character", []byte("�"), "�"},
		{"escaped replacement character", []byte(`\ufffd`), "�"},
		{"literal escaped backslash", []byte(`\\ud800`), `\ud800`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, v, path := generatedVersion(t)
			replaceDescription(t, path, tc.value)
			got, err := m.Get(v.ID)
			if err != nil || got.Spec.Description != tc.want {
				t.Fatalf("valid metadata refused or changed: %q %v", got.Spec.Description, err)
			}
			sealed, err := m.Seal(v.ID)
			if err != nil || sealed.SealedAt.IsZero() || sealed.Spec.Description != tc.want {
				t.Fatalf("valid metadata could not be sealed: %v", err)
			}
		})
	}
}
