package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/service"
)

func TestOfflineStorageKeyOwnership(t *testing.T) {
	root := t.TempDir()
	s, err := service.New(root, "go", "unavailable")
	if err != nil {
		t.Fatal(err)
	}
	e, err := s.Evidence.Append(evidence.Event{AccountID: "a", RunID: "run", EnvironmentID: "env"}, []byte("private raw"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = maintainStorageKey(context.Background(), root, "legacy", true); err == nil {
		t.Fatal("live service ownership bypassed")
	}
	if _, err = s.Call(context.Background(), "agent", "storage.key.status", nil); err == nil {
		t.Fatal("delegated key inspection")
	}
	if _, err = s.Call(context.Background(), "owner", "storage.key.status", nil); err != nil {
		t.Fatal(err)
	}
	s.Close()
	r, err := maintainStorageKey(context.Background(), root, "legacy", true)
	if err != nil {
		t.Fatal(err)
	}
	if r.(evidence.RotationReport).VerifiedArtifacts != 1 {
		t.Fatal(r)
	}
	s, err = service.New(root, "go", "unavailable")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	raw, err := s.Evidence.Raw("a", "run", e.Artifact)
	if err != nil || string(raw) != "private raw" {
		t.Fatal(err)
	}
	audit, err := os.ReadFile(filepath.Join(root, "audit.jsonl"))
	if err != nil || len(audit) == 0 {
		t.Fatal("maintenance audit missing", err)
	}
	if _, err = maintainStorageKey(context.Background(), t.TempDir(), "legacy", true); err == nil {
		t.Fatal("maintenance created a new store")
	}
}
