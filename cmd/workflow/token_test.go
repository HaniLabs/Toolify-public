package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/service"
)

func TestCreateTokenFilePrivateAndExclusive(t *testing.T) {
	root := t.TempDir()
	s, err := service.New(filepath.Join(root, "state"), "missing-go", "missing-cua")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	server := httptest.NewServer(s.Handler(map[string]string{"owner-test": "owner"}))
	defer server.Close()
	path := filepath.Join(root, "agent.token")
	metadata, err := createTokenFile(context.Background(), server.URL, "owner-test", "agent", "test", 60, path)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	token := strings.TrimSpace(string(raw))
	if len(token) != 101 || bytes.Contains(metadata, []byte(token)) {
		t.Fatal("private-file disclosure")
	}
	st, _ := os.Stat(path)
	if st.Mode().Perm() != 0600 {
		t.Fatal("file permissions", st.Mode())
	}
	var summary service.TokenSummary
	if err = json.Unmarshal(metadata, &summary); err != nil {
		t.Fatal(err)
	}
	if _, err = createTokenFile(context.Background(), server.URL, "owner-test", "agent", "duplicate", 60, path); err == nil {
		t.Fatal("existing file overwritten")
	}
	page, err := s.Call(context.Background(), "owner", "principal.token.list", nil)
	if err != nil || len(page.(service.Page).Items) != 1 {
		t.Fatal("existing destination minted another token", err)
	}
	symlink := filepath.Join(root, "link.token")
	if err = os.Symlink(path, symlink); err != nil {
		t.Fatal(err)
	}
	if _, err = createTokenFile(context.Background(), server.URL, "owner-test", "agent", "link", 60, symlink); err == nil {
		t.Fatal("symlink followed")
	}
	if _, err = createTokenFile(context.Background(), server.URL, "owner-test", "owner", "invalid", 60, filepath.Join(root, "invalid.token")); err == nil {
		t.Fatal("owner credential issued")
	}
	if _, err = os.Stat(filepath.Join(root, "invalid.token")); !os.IsNotExist(err) {
		t.Fatal("failed issuance left file", err)
	}
	if _, err = createTokenFile(context.Background(), "http://example.com", "owner-test", "agent", "remote", 60, filepath.Join(root, "remote.token")); err == nil {
		t.Fatal("external issuance allowed")
	}
}
