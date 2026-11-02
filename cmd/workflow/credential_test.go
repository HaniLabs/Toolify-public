package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/service"
)

func TestCredentialFilePrivateInputAndNoRedirect(t *testing.T) {
	secret := "fixture-private-CLI-token-123456789"
	root := t.TempDir()
	path := filepath.Join(root, "credential")
	os.WriteFile(path, []byte(secret+"\n"), 0600)
	received := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request service.Request
		if json.NewDecoder(r.Body).Decode(&request) != nil || request.Operation != "account.credential.import" || request.Arguments["secret"] != secret {
			t.Error("incorrect import request")
		}
		received++
		json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{"state": "stored", "accidental_echo": secret}})
	}))
	defer server.Close()
	out, err := importCredentialFile(context.Background(), server.URL, "owner", "a", path, 1, 3600)
	if err != nil || strings.Contains(string(out), secret) || !strings.Contains(string(out), "stored") || received != 1 {
		t.Fatal("private file import failed", err)
	}
	os.Chmod(path, 0644)
	if _, err = importCredentialFile(context.Background(), server.URL, "owner", "a", path, 1, 3600); err == nil {
		t.Fatal("public file accepted")
	}
	os.Chmod(path, 0600)
	link := filepath.Join(root, "link")
	os.Symlink(path, link)
	if _, err = importCredentialFile(context.Background(), server.URL, "owner", "a", link, 1, 3600); err == nil {
		t.Fatal("symlink accepted")
	}
	if _, err = importCredentialFile(context.Background(), "http://example.com", "owner", "a", path, 1, 3600); err == nil {
		t.Fatal("remote secret delivery accepted")
	}
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", server.URL)
		w.WriteHeader(http.StatusTemporaryRedirect)
		fmt.Fprint(w, `{"error":"redirect"}`)
	}))
	defer redirect.Close()
	if _, err = importCredentialFile(context.Background(), redirect.URL, "owner", "a", path, 1, 3600); err == nil {
		t.Fatal("redirect accepted")
	}
	if received != 1 {
		t.Fatal("redirect forwarded credential")
	}
}
