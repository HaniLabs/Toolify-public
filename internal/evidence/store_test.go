package evidence

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScopeRedactionEncryptionAndDeletion(t *testing.T) {
	dir := t.TempDir()
	s, e := New(dir)
	if e != nil {
		t.Fatal(e)
	}
	raw := []byte(`{"nested":{"password":"real-secret"}}`)
	ev, e := s.Append(Event{RunID: "run1", AccountID: "account1", EnvironmentID: "env1", Kind: "request", Data: map[string]any{"nested": map[string]any{"password": "real-secret"}, "body": string(raw), "url": "https://example.test/?access_token=real-secret&q=blue"}}, raw)
	if e != nil {
		t.Fatal(e)
	}
	b, _ := json.Marshal(ev)
	if strings.Contains(string(b), "real-secret") {
		t.Fatal("secret leaked to public evidence")
	}
	if len(mustSearch(t, s, "account2", Query{})) != 0 {
		t.Fatal("account isolation failed")
	}
	if _, e = s.Raw("account2", "run1", ev.Artifact); e == nil {
		t.Fatal("cross-account artifact access")
	}
	sealed, _ := os.ReadFile(filepath.Join(dir, "raw", ev.Artifact))
	if strings.Contains(string(sealed), "real-secret") {
		t.Fatal("raw stored plaintext")
	}
	plain, e := s.Raw("account1", "run1", ev.Artifact)
	if e != nil || string(plain) != string(raw) {
		t.Fatalf("raw roundtrip: %s %v", plain, e)
	}
	s2, e := New(dir)
	if e != nil || len(mustSearch(t, s2, "account1", Query{})) != 1 {
		t.Fatal("restart lost evidence", e)
	}
	if e = s2.DeleteRun("account1", "run1"); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(filepath.Join(dir, "raw", ev.Artifact)); !os.IsNotExist(e) {
		t.Fatal("raw not deleted")
	}
	s3, e := New(dir)
	if e != nil || len(mustSearch(t, s3, "account1", Query{})) != 0 {
		t.Fatal("deletion not durable")
	}
}
func TestSearchBoundsAndDetachedResults(t *testing.T) {
	s, _ := New(t.TempDir())
	for i := 0; i < 205; i++ {
		_, e := s.Append(Event{RunID: "run", AccountID: "a", EnvironmentID: "e", Data: map[string]any{"key": "value"}}, nil)
		if e != nil {
			t.Fatal(e)
		}
	}
	rows := mustSearch(t, s, "a", Query{Limit: 9999})
	if len(rows) != 100 {
		t.Fatal(len(rows))
	}
	rows[0].Data["key"] = "mutated"
	if mustSearch(t, s, "a", Query{})[0].Data["key"] != "value" {
		t.Fatal("index mutated")
	}
	if len(mustSearch(t, s, "a", Query{After: 200, Limit: 200})) != 5 {
		t.Fatal("pagination")
	}
}

func TestSequenceSurvivesDeletingAllEvidence(t *testing.T) {
	root := t.TempDir()
	s, _ := New(root)
	a, e := s.Append(Event{RunID: "run", AccountID: "a", EnvironmentID: "env"}, nil)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.DeleteRun("a", "run"); e != nil {
		t.Fatal(e)
	}
	next, e := New(root)
	if e != nil {
		t.Fatal(e)
	}
	b, e := next.Append(Event{RunID: "another", AccountID: "a", EnvironmentID: "env"}, nil)
	if e != nil || b.Sequence <= a.Sequence {
		t.Fatal("cursor was reused", a.Sequence, b.Sequence, e)
	}
}
func TestOrphanedRawArtifactsAreRemovedOnRestart(t *testing.T) {
	root := t.TempDir()
	s, _ := New(root)
	v, e := s.Append(Event{RunID: "run", AccountID: "a", EnvironmentID: "env"}, []byte("protected raw"))
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(root, "events.jsonl"), nil, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = New(root); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(filepath.Join(root, "raw", v.Artifact)); !os.IsNotExist(e) {
		t.Fatal("orphan remained after journal deletion")
	}
}
func TestProcessAndResourceQuery(t *testing.T) {
	s, _ := New(t.TempDir())
	v, e := s.Append(Event{RunID: "run", AccountID: "a", EnvironmentID: "env", ProcessID: 123}, []byte("raw"))
	if e != nil {
		t.Fatal(e)
	}
	if len(mustSearch(t, s, "a", Query{ProcessID: 456})) != 0 {
		t.Fatal("process filter ignored")
	}
	if len(mustSearch(t, s, "a", Query{ProcessID: 123, Resource: v.Artifact})) != 1 {
		t.Fatal("resource filter mismatch")
	}
}

func TestTornFinalAppendIsQuarantinedWithoutLosingCommittedEvents(t *testing.T) {
	root := t.TempDir()
	s, _ := New(root)
	v, e := s.Append(Event{RunID: "run", AccountID: "a", EnvironmentID: "env"}, nil)
	if e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(root, "events.jsonl")
	f, e := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0600)
	if e != nil {
		t.Fatal(e)
	}
	tail := `{"run_id":"torn","data":{"partial":"sensitive-fragment`
	f.WriteString(tail)
	f.Close()
	recovered, e := New(root)
	if e != nil {
		t.Fatal(e)
	}
	rows := mustSearch(t, recovered, "a", Query{})
	if len(rows) != 1 || rows[0].ID != v.ID {
		t.Fatal("committed evidence changed")
	}
	data, _ := os.ReadFile(path)
	if strings.Contains(string(data), "torn") {
		t.Fatal("tail not removed")
	}
	files, _ := os.ReadDir(filepath.Join(root, "quarantine"))
	if len(files) != 2 {
		t.Fatal("missing quarantine")
	}
	for _, entry := range files {
		raw, _ := os.ReadFile(filepath.Join(root, "quarantine", entry.Name()))
		if strings.Contains(string(raw), "sensitive-fragment") {
			t.Fatal("quarantine exposed plaintext")
		}
	}
}
func TestCommittedCorruptionAndMissingKeyFailClosed(t *testing.T) {
	root := t.TempDir()
	s, _ := New(root)
	_, e := s.Append(Event{RunID: "run", AccountID: "a", EnvironmentID: "env"}, []byte("raw"))
	if e != nil {
		t.Fatal(e)
	}
	key, _ := os.ReadFile(filepath.Join(root, "key"))
	os.Remove(filepath.Join(root, "key"))
	if _, e = New(root); e == nil {
		t.Fatal("missing key silently replaced")
	}
	os.WriteFile(filepath.Join(root, "key"), key, 0600)
	path := filepath.Join(root, "events.jsonl")
	os.WriteFile(path, []byte("not-json\n"), 0600)
	if _, e = New(root); e == nil {
		t.Fatal("committed corruption ignored")
	}
	data, _ := os.ReadFile(path)
	if string(data) != "not-json\n" {
		t.Fatal("corrupt committed file was changed")
	}
}

func TestRedactionPreservesEmbeddedNumericTokens(t *testing.T) {
	input := `{"amount":0.10000000000000001,"large":9007199254740993,"token":"sensitive-value"}`
	public := Redact(input).(string)
	for _, token := range []string{"0.10000000000000001", "9007199254740993", "[REDACTED]"} {
		if !strings.Contains(public, token) {
			t.Fatal("redaction lost token", public)
		}
	}
	if strings.Contains(public, "sensitive-value") {
		t.Fatal("redaction leaked secret")
	}
	store, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	event, err := store.Append(Event{RunID: "run", AccountID: "account", EnvironmentID: "env", Data: map[string]any{"text": input}}, []byte(input))
	if err != nil {
		t.Fatal(err)
	}
	got, found, err := store.Find("account", "run", event.ID)
	if err != nil || !found {
		t.Fatal(err)
	}
	if got.Data["text"] != public {
		t.Fatal("journal changed embedded numeric precision")
	}
	var typed struct {
		Amount json.Number `json:"amount"`
		Token  string      `json:"token"`
	}
	typed.Amount = "0.10000000000000001"
	typed.Token = "sensitive-value"
	raw, _ := json.Marshal(Redact(typed))
	if !strings.Contains(string(raw), "0.10000000000000001") || strings.Contains(string(raw), "sensitive-value") {
		t.Fatal("typed redaction changed precision or leaked", string(raw))
	}
}
