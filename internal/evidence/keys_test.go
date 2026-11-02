package evidence

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func rotationFixture(t *testing.T) (*Store, string, []Event) {
	t.Helper()
	root := t.TempDir()
	s, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	var events []Event
	for _, account := range []string{"a", "b"} {
		e, err := s.Append(Event{AccountID: account, RunID: "run", EnvironmentID: "env", Kind: "auth.handoff"}, []byte("protected credential for "+account))
		if err != nil {
			t.Fatal(err)
		}
		events = append(events, e)
	}
	return s, root, events
}
func assertRotationReadable(t *testing.T, s *Store, events []Event) {
	t.Helper()
	for _, e := range events {
		raw, err := s.Raw(e.AccountID, e.RunID, e.Artifact)
		if err != nil || string(raw) != "protected credential for "+e.AccountID {
			t.Fatal("lost protected material", err)
		}
		if _, err = s.Raw("foreign", e.RunID, e.Artifact); err == nil {
			t.Fatal("cross-account artifact access")
		}
	}
}
func TestStorageKeyRotationAndQuarantine(t *testing.T) {
	s, root, events := rotationFixture(t)
	oldKey, _ := os.ReadFile(filepath.Join(root, "key"))
	oldAEAD, _ := makeAEAD(oldKey)
	f, err := os.OpenFile(filepath.Join(root, "events.jsonl"), os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString("private unfinished append")
	f.Close()
	s, err = New(root)
	if err != nil {
		t.Fatal(err)
	}
	journal, _ := os.ReadFile(filepath.Join(root, "events.jsonl"))
	first, err := s.RotateKey(context.Background(), "legacy")
	if err != nil || first.RotationPending || first.VerifiedArtifacts != 2 || first.VerifiedQuarantines != 1 || first.Rewritten != 3 {
		t.Fatal(first, err)
	}
	if _, err = os.Stat(filepath.Join(root, "key")); !os.IsNotExist(err) {
		t.Fatal("legacy key retained", err)
	}
	assertRotationReadable(t, s, events)
	for _, e := range events {
		blob, _ := os.ReadFile(filepath.Join(root, "raw", e.Artifact))
		payload := blob[len(envelopePrefix)+32:]
		n := oldAEAD.NonceSize()
		bound := append(append([]byte{}, blob[:len(envelopePrefix)+32]...), []byte(e.AccountID+"/"+e.RunID+"/"+e.Artifact)...)
		if _, err = oldAEAD.Open(nil, payload[:n], payload[n:], bound); err == nil {
			t.Fatal("retired key still decrypts")
		}
	}
	entries, _ := os.ReadDir(filepath.Join(root, "quarantine"))
	for _, entry := range entries {
		if generationID.MatchString(entry.Name()) {
			blob, _ := os.ReadFile(filepath.Join(root, "quarantine", entry.Name()))
			raw, id, err := s.open(blob, []byte("journal-tail:"+entry.Name()))
			if err != nil || id != first.ActiveKeyID || string(raw) != "private unfinished append" {
				t.Fatal("quarantine lost", err)
			}
		}
	}
	s, err = New(root)
	if err != nil {
		t.Fatal(err)
	}
	assertRotationReadable(t, s, events)
	if _, err = s.RotateKey(context.Background(), "legacy"); err == nil {
		t.Fatal("stale rotation accepted")
	}
	second, err := s.RotateKey(context.Background(), first.ActiveKeyID)
	if err != nil || second.ActiveKeyID == first.ActiveKeyID || second.RetainedKeys != 1 {
		t.Fatal(second, err)
	}
	assertRotationReadable(t, s, events)
	got, _ := os.ReadFile(filepath.Join(root, "events.jsonl"))
	if !bytes.Equal(got, journal) {
		t.Fatal("references changed")
	}
	serialized, _ := json.Marshal(second)
	if bytes.Contains(serialized, oldKey) || bytes.Contains(serialized, []byte("\"keys\"")) {
		t.Fatal("key material exposed")
	}
	for _, path := range []string{"keyring.json", "raw/" + events[0].Artifact} {
		info, _ := os.Stat(filepath.Join(root, path))
		if info.Mode().Perm() != 0600 {
			t.Fatal("private permissions", path)
		}
	}
	// New artifacts use the active generation; retirement/deletion still works.
	e, err := s.Append(Event{AccountID: "a", RunID: "new", EnvironmentID: "env"}, []byte("new material"))
	if err != nil {
		t.Fatal(err)
	}
	if err = s.DeleteRun("a", "new"); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Raw("a", "new", e.Artifact); err == nil {
		t.Fatal("deleted artifact accessible")
	}
}
func TestStorageRotationResumesMixedGeneration(t *testing.T) {
	s, root, events := rotationFixture(t)
	path := filepath.Join(root, "raw", events[1].Artifact)
	original, _ := os.ReadFile(path)
	corrupt := append([]byte{}, original...)
	corrupt[len(corrupt)-1] ^= 1
	os.WriteFile(path, corrupt, 0600)
	failed, err := s.RotateKey(context.Background(), "legacy")
	if err == nil || !failed.RotationPending || failed.Rewritten != 1 || failed.RetainedKeys != 2 {
		t.Fatal(failed, err)
	}
	// Process restart retains both keys. The already-rewritten first account is
	// readable; damage is refused rather than discarded or treated as completion.
	s, err = New(root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Raw("a", "run", events[0].Artifact); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Raw("b", "run", events[1].Artifact); err == nil {
		t.Fatal("corrupt artifact accepted")
	}
	// A service reopened before maintenance resumes can append under the active
	// key. Those records must remain readable without creating another generation.
	newEvent, err := s.Append(Event{AccountID: "c", RunID: "run", EnvironmentID: "env"}, []byte("protected credential for c"))
	if err != nil {
		t.Fatal(err)
	}
	events = append(events, newEvent)
	// Restore the damaged ciphertext from an operator's verified backup and
	// resume the exact pending generation, without generating a third key.
	os.WriteFile(path, original, 0600)
	done, err := s.RotateKey(context.Background(), failed.ActiveKeyID)
	if err != nil || done.RotationPending || done.ActiveKeyID != failed.ActiveKeyID || done.Rewritten != 1 {
		t.Fatal(done, err)
	}
	assertRotationReadable(t, s, events)
	// Header generation and scoped AAD are authenticated.
	x, _ := os.ReadFile(filepath.Join(root, "raw", events[0].Artifact))
	y, _ := os.ReadFile(path)
	os.WriteFile(path, x, 0600)
	if _, err = s.Raw("b", "run", events[1].Artifact); err == nil {
		t.Fatal("cross-scope ciphertext substitution")
	}
	os.WriteFile(path, y, 0600)
}
func TestStorageRotationFailureBeforeCommitAndCancellation(t *testing.T) {
	s, root, events := rotationFixture(t)
	os.Mkdir(filepath.Join(root, "keyring.json"), 0700)
	if _, err := s.RotateKey(context.Background(), "legacy"); err == nil {
		t.Fatal("failed key commit accepted")
	}
	if s.KeyStatus().ActiveKeyID != "legacy" {
		t.Fatal("failed commit changed memory")
	}
	assertRotationReadable(t, s, events)
	os.Remove(filepath.Join(root, "keyring.json"))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.RotateKey(ctx, "legacy"); err == nil {
		t.Fatal("canceled rotation accepted")
	}
	if s.KeyStatus().ActiveKeyID != "legacy" {
		t.Fatal("canceled rotation changed key")
	}
	if _, err := s.RotateKey(context.Background(), "legacy"); err != nil {
		t.Fatal(err)
	}
	// A broken manifest cannot silently downgrade to an old standalone key.
	os.WriteFile(filepath.Join(root, "key"), make([]byte, 32), 0600)
	os.WriteFile(filepath.Join(root, "keyring.json"), []byte("{}"), 0600)
	if _, err := New(root); err == nil {
		t.Fatal("invalid manifest fell back to legacy")
	}
}
