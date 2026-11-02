package service

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/storage"
)

const ownerTokenPrefix = "wfo_"

type OwnerTokenStatus struct {
	Fingerprint string `json:"fingerprint"`
	TokenFile   string `json:"token_file"`
	FileMatches bool   `json:"file_matches"`
	Rotated     bool   `json:"rotated"`
	Warning     string `json:"warning,omitempty"`
}

func readOwnerToken(path string) (string, error) {
	before, e := os.Lstat(path)
	if e != nil {
		return "", e
	}
	if !before.Mode().IsRegular() || before.Mode().Perm()&0077 != 0 {
		return "", errors.New("owner token must be a private regular file, without symlinks or group/other permissions")
	}
	f, e := os.Open(path)
	if e != nil {
		return "", e
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !os.SameFile(before, info) || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return "", errors.New("owner token file changed during open")
	}
	raw, e := io.ReadAll(io.LimitReader(f, 130))
	if e != nil || len(raw) > 129 {
		return "", errors.New("owner token file unavailable or oversized")
	}
	token := strings.TrimSpace(string(raw))
	secret := strings.TrimPrefix(token, ownerTokenPrefix)
	decoded, e := hex.DecodeString(secret)
	if e != nil || len(secret) != 64 || len(decoded) != 32 {
		return "", errors.New("owner token requires a 256-bit hexadecimal secret, optionally prefixed wfo_")
	}
	return token, nil
}
func newOwnerToken() (string, error) {
	raw := make([]byte, 32)
	if _, e := rand.Read(raw); e != nil {
		return "", e
	}
	return ownerTokenPrefix + hex.EncodeToString(raw), nil
}

// ConfigureOwnerToken runs while the service owns its exclusive state lock.
// Only the digest is retained by the authenticator; the private file is the
// single restart authority. Existing 64-hex bootstrap credentials are accepted.
func (s *Service) ConfigureOwnerToken() (OwnerTokenStatus, error) {
	s.ownerMu.Lock()
	defer s.ownerMu.Unlock()
	if s.ownerDigest != "" {
		return s.ownerTokenStatusLocked(), nil
	}
	if runtime.GOOS == "windows" {
		return OwnerTokenStatus{}, errors.New("owner token files require validated Windows ACL handling; unavailable")
	}
	path := filepath.Join(s.root, "owner.token")
	token, e := readOwnerToken(path)
	if os.IsNotExist(e) {
		token, e = newOwnerToken()
		if e == nil {
			_, e = storage.WriteCommitted(path, []byte(token+"\n"))
		}
	}
	if e != nil {
		return OwnerTokenStatus{}, e
	}
	s.ownerDigest = tokenDigest(token)
	return s.ownerTokenStatusLocked(), nil
}
func (s *Service) ownerAuthentication(token string) (configured, accepted bool) {
	s.ownerMu.RLock()
	defer s.ownerMu.RUnlock()
	return s.ownerDigest != "", s.ownerDigest != "" && subtle.ConstantTimeCompare([]byte(s.ownerDigest), []byte(tokenDigest(token))) == 1
}
func (s *Service) ownerTokenStatusLocked() OwnerTokenStatus {
	path := filepath.Join(s.root, "owner.token")
	token, e := readOwnerToken(path)
	return OwnerTokenStatus{Fingerprint: s.ownerDigest, TokenFile: path, FileMatches: e == nil && tokenDigest(token) == s.ownerDigest}
}
func (s *Service) ownerToken(principal, op string, args map[string]any) (any, error) {
	if principal != "owner" {
		return nil, errors.New("owner required")
	}
	s.ownerMu.Lock()
	defer s.ownerMu.Unlock()
	if s.ownerDigest == "" {
		return nil, errors.New("private-file owner authentication is not configured")
	}
	status := s.ownerTokenStatusLocked()
	if op == "owner.token.status" {
		if len(args) != 0 {
			return nil, errors.New("owner.token.status takes no arguments")
		}
		return status, nil
	}
	if op != "owner.token.rotate" || len(args) != 1 || stringArg(args, "expected_fingerprint") != s.ownerDigest {
		return nil, errors.New("current expected_fingerprint required; inspect owner.token.status")
	}
	if !status.FileMatches {
		return nil, errors.New("owner token file differs from live authority; restore the file or restart before rotating")
	}
	token, e := newOwnerToken()
	if e != nil {
		return nil, e
	}
	previous := s.ownerDigest
	audit := func(phase string) error {
		row := map[string]any{"at": time.Now().UTC(), "principal": "owner", "operation": "owner.token.rotate", "phase": phase, "previous_fingerprint": previous, "new_fingerprint": tokenDigest(token)}
		return s.appendAudit(row)
	}
	if e = audit("started"); e != nil {
		return nil, errors.New("owner rotation audit unavailable; token unchanged")
	}
	write := storage.WriteCommitted
	if s.ownerTokenWrite != nil {
		write = s.ownerTokenWrite
	}
	committed, e := write(status.TokenFile, []byte(token+"\n"))
	if !committed {
		return nil, errors.New("owner token replacement failed; inspect current status before retrying")
	}
	// Rename is the commit point, even if directory sync failed. Never retain
	// the old live credential once the file contains its replacement.
	s.ownerDigest = tokenDigest(token)
	status = s.ownerTokenStatusLocked()
	status.Rotated = true
	if e != nil {
		status.Warning = "replacement installed but directory durability was not confirmed; inspect status and preserve the private token file"
	}
	if e = audit("committed"); e != nil {
		status.Warning = "replacement installed but completion audit could not be persisted; inspect status before further changes"
	}
	return status, nil
}
