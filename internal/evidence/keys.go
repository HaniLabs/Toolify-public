package evidence

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/storage"
)

const envelopePrefix = "WFP-AESGCM-v1\x00"

var generationID = regexp.MustCompile(`^[a-f0-9]{32}$`)

// Keys never leave the evidence package. The old key remains available until
// every referenced artifact and quarantined journal tail has been authenticated
// and durably replaced. A crash may leave a mixed generation, which is readable.
type keyRing struct {
	Version int               `json:"version"`
	Active  string            `json:"active"`
	Keys    map[string][]byte `json:"keys"`
	Started time.Time         `json:"started"`
}
type KeyStatus struct {
	ActiveKeyID     string `json:"active_key_id"`
	Format          string `json:"format"`
	RotationPending bool   `json:"rotation_pending"`
	RetainedKeys    int    `json:"retained_keys"`
}
type RotationReport struct {
	KeyStatus
	VerifiedArtifacts   int `json:"verified_artifacts"`
	VerifiedQuarantines int `json:"verified_quarantines"`
	Rewritten           int `json:"rewritten"`
}

func makeAEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, errors.New("invalid evidence encryption key")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
func (s *Store) loadKeys() error {
	b, err := os.ReadFile(filepath.Join(s.root, "keyring.json"))
	if err == nil {
		var ring keyRing
		if json.Unmarshal(b, &ring) != nil || ring.Version != 1 || !generationID.MatchString(ring.Active) || len(ring.Keys) < 1 || len(ring.Keys) > 2 || len(ring.Keys[ring.Active]) != 32 {
			return errors.New("invalid evidence keyring; refusing legacy fallback")
		}
		for id, key := range ring.Keys {
			if (id != "legacy" && !generationID.MatchString(id)) || len(key) != 32 {
				return errors.New("invalid evidence keyring entry")
			}
		}
		s.keys = &ring
		s.aead, err = makeAEAD(ring.Keys[ring.Active])
		return err
	}
	if !os.IsNotExist(err) {
		return err
	}
	keyPath := filepath.Join(s.root, "key")
	key, err := os.ReadFile(keyPath)
	if os.IsNotExist(err) {
		entries, readErr := os.ReadDir(filepath.Join(s.root, "raw"))
		if readErr != nil {
			return readErr
		}
		journal, statErr := os.Stat(filepath.Join(s.root, "events.jsonl"))
		quarantine, qErr := os.ReadDir(filepath.Join(s.root, "quarantine"))
		if qErr != nil && !os.IsNotExist(qErr) {
			return qErr
		}
		if statErr != nil && !os.IsNotExist(statErr) {
			return statErr
		}
		if len(entries) > 0 || len(quarantine) > 0 || (statErr == nil && journal.Size() > 0) {
			return errors.New("encryption key is missing for an existing evidence store")
		}
		key = make([]byte, 32)
		if _, err = rand.Read(key); err != nil {
			return err
		}
		if err = storage.Write(keyPath, key); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	s.legacy = key
	s.aead, err = makeAEAD(key)
	return err
}
func (s *Store) keyStatusLocked() KeyStatus {
	if s.keys == nil {
		return KeyStatus{ActiveKeyID: "legacy", Format: "legacy AES-256-GCM", RetainedKeys: 1}
	}
	return KeyStatus{ActiveKeyID: s.keys.Active, Format: "versioned AES-256-GCM", RotationPending: len(s.keys.Keys) > 1, RetainedKeys: len(s.keys.Keys)}
}
func (s *Store) KeyStatus() KeyStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.keyStatusLocked()
}
func (s *Store) seal(raw, aad []byte) ([]byte, error) {
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	if s.keys == nil {
		return s.aead.Seal(nonce, nonce, raw, aad), nil
	}
	header := []byte(envelopePrefix + s.keys.Active)
	bound := append(append([]byte{}, header...), aad...)
	out := append(header, nonce...)
	return s.aead.Seal(out, nonce, raw, bound), nil
}
func (s *Store) open(b, aad []byte) ([]byte, string, error) {
	id := "legacy"
	var key []byte
	var header []byte
	if bytes.HasPrefix(b, []byte(envelopePrefix)) {
		n := len(envelopePrefix) + 32
		if len(b) < n || s.keys == nil {
			return nil, "", errors.New("unavailable evidence key generation")
		}
		header, b = b[:n], b[n:]
		id = string(header[len(envelopePrefix):])
	}
	if s.keys == nil {
		key = s.legacy
	} else {
		key = s.keys.Keys[id]
	}
	aead, err := makeAEAD(key)
	if err != nil {
		return nil, id, errors.New("unavailable evidence key generation")
	}
	n := aead.NonceSize()
	if len(b) < n+aead.Overhead() {
		return nil, id, errors.New("invalid protected evidence")
	}
	bound := append(append([]byte{}, header...), aad...)
	raw, err := aead.Open(nil, b[:n], b[n:], bound)
	if err != nil {
		return nil, id, errors.New("protected evidence authentication failed")
	}
	return raw, id, nil
}
func (s *Store) installKeys(ring keyRing) error {
	b, err := json.MarshalIndent(ring, "", "  ")
	if err != nil {
		return err
	}
	committed, err := storage.WriteCommitted(filepath.Join(s.root, "keyring.json"), b)
	if committed {
		s.keys = &ring
		s.aead, _ = makeAEAD(ring.Keys[ring.Active])
		s.legacy = nil
	}
	return err
}

// RotateKey requires exclusive service-directory ownership by the caller. The
// product exposes this only through offline CLI maintenance, avoiding collector
// queue loss while a potentially large evidence store is rewritten.
// When pending, the expected active generation resumes that same rotation.
func (s *Store) RotateKey(ctx context.Context, expected string) (report RotationReport, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer func() { report.KeyStatus = s.keyStatusLocked() }()
	if expected == "" || expected != s.keyStatusLocked().ActiveKeyID {
		return report, errors.New("storage key generation changed; inspect storage.key.status before retrying")
	}
	if err = ctx.Err(); err != nil {
		return report, err
	}
	if s.keys == nil || len(s.keys.Keys) == 1 {
		id, key := ID(), make([]byte, 32)
		if _, err = rand.Read(key); err != nil {
			return report, err
		}
		keys := map[string][]byte{id: key}
		if s.keys == nil {
			keys["legacy"] = s.legacy
		} else {
			keys[s.keys.Active] = s.keys.Keys[s.keys.Active]
		}
		if err = s.installKeys(keyRing{Version: 1, Active: id, Keys: keys, Started: time.Now().UTC()}); err != nil {
			return report, err
		}
	}
	// References and AAD remain stable, including executable credential handoffs.
	seen := map[string]bool{}
	for _, event := range s.events {
		if event.Artifact == "" {
			continue
		}
		if !artifactName.MatchString(event.Artifact) || seen[event.Artifact] {
			return report, errors.New("invalid or duplicate protected artifact reference")
		}
		seen[event.Artifact] = true
		if err = s.rotateBlob(ctx, filepath.Join(s.root, "raw", event.Artifact), []byte(event.AccountID+"/"+event.RunID+"/"+event.Artifact), &report); err != nil {
			return report, err
		}
		report.VerifiedArtifacts++
	}
	entries, err := os.ReadDir(filepath.Join(s.root, "quarantine"))
	if err != nil && !os.IsNotExist(err) {
		return report, err
	}
	for _, entry := range entries {
		if !generationID.MatchString(entry.Name()) {
			continue
		} // metadata is public; incomplete private temp files are not committed evidence
		if err = s.rotateBlob(ctx, filepath.Join(s.root, "quarantine", entry.Name()), []byte("journal-tail:"+entry.Name()), &report); err != nil {
			return report, err
		}
		report.VerifiedQuarantines++
	}
	if err = ctx.Err(); err != nil {
		return report, err
	}
	// Remove orphan ciphertext before retiring keys. New() already does this,
	// but the package can also be used directly by an exclusive caller.
	if err = s.gcLocked(); err != nil {
		return report, err
	}
	if err = os.Remove(filepath.Join(s.root, "key")); err != nil && !os.IsNotExist(err) {
		return report, err
	}
	dir, err := os.Open(s.root)
	if err != nil {
		return report, err
	}
	err = dir.Sync()
	dir.Close()
	if err != nil {
		return report, err
	}
	ring := *s.keys
	ring.Keys = map[string][]byte{ring.Active: ring.Keys[ring.Active]}
	if err = s.installKeys(ring); err != nil {
		return report, err
	}
	return report, nil
}
func (s *Store) rotateBlob(ctx context.Context, path string, aad []byte, report *RotationReport) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > (4<<20)+256 {
		return fmt.Errorf("protected evidence unavailable or invalid: %s", filepath.Base(path))
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	raw, id, err := s.open(b, aad)
	if err != nil {
		return err
	}
	if id == s.keys.Active {
		return nil
	}
	sealed, err := s.seal(raw, aad)
	if err != nil {
		return err
	}
	if err = storage.Write(path, sealed); err != nil {
		return err
	}
	report.Rewritten++
	return nil
}
