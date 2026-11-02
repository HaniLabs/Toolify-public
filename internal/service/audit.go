package service

import (
	"bufio"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/jsonvalue"
)

const auditLineLimit = 8192
const auditScanLimit = 1 << 20

// These are completion observations, not a transaction log or proof of outcome.
// Deliberately omit arguments, error text, maintenance results and credentials.
type AuditEntry struct {
	Offset    int64     `json:"offset"`
	At        time.Time `json:"at"`
	Principal string    `json:"principal"`
	Operation string    `json:"operation"`
	AccountID string    `json:"account_id,omitempty"`
	Phase     string    `json:"phase,omitempty"`
	Success   *bool     `json:"success,omitempty"`
	RunID     string    `json:"run_id,omitempty"`
	JobID     string    `json:"job_id,omitempty"`
	VersionID string    `json:"version_id,omitempty"`
	EventRef  string    `json:"event_ref,omitempty"`
	JobState  string    `json:"job_state,omitempty"`
}

type AuditHealth struct {
	SyncedWrites           uint64    `json:"synced_writes_since_start"`
	FailedWrites           uint64    `json:"failed_writes_since_start"`
	LastSync               time.Time `json:"last_sync,omitempty"`
	Fenced                 bool      `json:"writer_fenced"`
	HistoricalCompleteness string    `json:"historical_completeness"`
}

type AuditPage struct {
	Entries       []AuditEntry `json:"entries"`
	Next          string       `json:"next_cursor,omitempty"`
	HasMore       bool         `json:"has_more"`
	ScannedBytes  int64        `json:"scanned_bytes"`
	SnapshotBytes int64        `json:"snapshot_bytes"`
	Health        AuditHealth  `json:"write_health"`
}

type auditCursor struct {
	Offset int64  `json:"offset"`
	End    int64  `json:"end"`
	Filter string `json:"filter"`
}

func (s *Service) auditHealthLocked() AuditHealth {
	h := s.auditHealth
	h.HistoricalCompleteness = "unknown; completion-only records, pre-upgrade writes unsynced, crash and failed-write gaps possible"
	return h
}

func auditLabel(v string) string {
	if len(v) > 256 || strings.ContainsAny(v, "\x00\r\n") {
		return "[invalid identifier]"
	}
	return v
}

func (s *Service) audit(principal, op, account string, err error) {
	s.auditCall(principal, op, account, nil, err)
}

func (s *Service) auditCall(principal, op, account string, args map[string]any, err error) {
	row := map[string]any{"at": time.Now().UTC(), "principal": auditLabel(principal), "operation": auditLabel(op), "account_id": auditLabel(account), "success": err == nil}
	for _, key := range []string{"run_id", "job_id", "version_id"} {
		if value := stringArg(args, key); evidence.ValidID(value) {
			row[key] = value
		}
	}
	if run, event, ok := strings.Cut(stringArg(args, "event_ref"), "/"); ok && evidence.ValidID(run) && evidence.ValidID(event) {
		row["event_ref"] = run + "/" + event
	}
	_ = s.appendAudit(row)
}

func (s *Service) auditWorker(id string) {
	s.mu.Lock()
	j, ok := s.state.Jobs[id]
	s.mu.Unlock()
	if !ok {
		return
	}
	// Observed state after this worker returns, not a second outcome evaluator
	// or proof that state persistence succeeded. No input/output/error strings.
	_ = s.appendAudit(map[string]any{"at": time.Now().UTC(), "principal": auditLabel(j.Principal), "operation": "workflow.worker", "account_id": j.AccountID, "job_id": j.ID, "version_id": j.VersionID, "run_id": j.CaptureRunID, "job_state": j.State, "phase": "worker-returned"})
}

// All live service writers share this lock. Offline key maintenance already
// holds the state-directory service lock. A failed append fences further writes
// for this process; never append after a possibly partial record.
func (s *Service) appendAudit(row any) (err error) {
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	defer func() {
		if err != nil {
			s.auditHealth.FailedWrites++
			s.auditHealth.Fenced = true
		}
	}()
	if s.auditHealth.Fenced {
		return errors.New("audit writer fenced")
	}
	raw, err := json.Marshal(row)
	if err != nil || len(raw)+1 > auditLineLimit {
		return errors.New("audit record exceeds bound")
	}
	path := filepath.Join(s.root, "audit.jsonl")
	_, before := os.Lstat(path)
	created := os.IsNotExist(before)
	if created && s.auditIdentity != nil {
		return errors.New("audit file disappeared during service lifetime")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := s.auditFileInfo(f)
	if err != nil {
		return err
	}
	if info.Size() > 0 {
		var last [1]byte
		if _, err = f.ReadAt(last[:], info.Size()-1); err != nil {
			return err
		}
		if last[0] != '\n' {
			return errors.New("audit has an incomplete tail")
		}
	}
	if n, e := f.Write(append(raw, '\n')); e != nil || n != len(raw)+1 {
		return errors.New("audit append incomplete")
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if created {
		dir, e := os.Open(s.root)
		if e != nil {
			return e
		}
		err = dir.Sync()
		_ = dir.Close()
		if err != nil {
			return err
		}
	}
	if err = f.Close(); err != nil {
		return err
	}
	s.auditHealth.SyncedWrites++
	s.auditHealth.LastSync = time.Now().UTC()
	return nil
}

// Called under auditMu; reject symlinks and replacement during a live process.
func (s *Service) auditFileInfo(f *os.File) (os.FileInfo, error) {
	link, err := os.Lstat(filepath.Join(s.root, "audit.jsonl"))
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !link.Mode().IsRegular() || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || !os.SameFile(link, info) || s.auditIdentity != nil && !os.SameFile(s.auditIdentity, info) {
		return nil, errors.New("audit file identity or private mode changed")
	}
	s.auditIdentity = info
	return info, nil
}

func (s *Service) auditQuery(principal, op string, args map[string]any) (any, error) {
	if principal != "owner" {
		return nil, errors.New("owner required for audit access")
	}
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	if op == "audit.status" {
		if len(args) != 0 {
			return nil, errors.New("audit.status takes no arguments")
		}
		return s.auditHealthLocked(), nil
	}
	for key, value := range args {
		if value == nil {
			return nil, errors.New("null audit arguments are not supported")
		}
		if !contains([]string{"after", "limit", "account_id", "principal", "operation", "success"}, key) {
			return nil, errors.New("unsupported audit filter")
		}
	}
	var input struct {
		After     string `json:"after"`
		Limit     int    `json:"limit"`
		Account   string `json:"account_id"`
		Principal string `json:"principal"`
		Operation string `json:"operation"`
		Success   *bool  `json:"success"`
	}
	if err := decode(args, &input); err != nil {
		return nil, errors.New("invalid audit query")
	}
	if _, present := args["limit"]; !present {
		input.Limit = 50
	}
	if input.Limit < 1 || input.Limit > 100 || len(input.After) > 2048 {
		return nil, errors.New("audit limit must be 1..100 and cursor bounded")
	}
	for _, label := range []string{input.Account, input.Principal, input.Operation} {
		if auditLabel(label) != label {
			return nil, errors.New("invalid audit filter")
		}
	}
	filter, _ := json.Marshal([]any{input.Account, input.Principal, input.Operation, input.Success})
	digest := sha256.Sum256(filter)
	filterKey := base64.RawURLEncoding.EncodeToString(digest[:])
	if len(s.auditCursorKey) == 0 {
		s.auditCursorKey = make([]byte, 32)
		if _, err := rand.Read(s.auditCursorKey); err != nil {
			s.auditCursorKey = nil
			return nil, err
		}
	}
	f, err := os.Open(filepath.Join(s.root, "audit.jsonl"))
	if os.IsNotExist(err) && input.After == "" {
		if s.auditIdentity != nil {
			return nil, errors.New("audit file disappeared during service lifetime")
		}
		return AuditPage{Entries: []AuditEntry{}, Health: s.auditHealthLocked()}, nil
	}
	if err != nil {
		return nil, errors.New("audit file unavailable")
	}
	defer f.Close()
	info, err := s.auditFileInfo(f)
	if err != nil {
		return nil, err
	}
	cursor := auditCursor{End: info.Size(), Filter: filterKey}
	if input.After != "" {
		parts := strings.Split(input.After, ".")
		if len(parts) != 2 {
			return nil, errors.New("invalid or expired audit cursor")
		}
		raw, e := base64.RawURLEncoding.DecodeString(parts[0])
		sig, e2 := base64.RawURLEncoding.DecodeString(parts[1])
		mac := hmac.New(sha256.New, s.auditCursorKey)
		mac.Write(raw)
		if e != nil || e2 != nil || !hmac.Equal(sig, mac.Sum(nil)) || json.Unmarshal(raw, &cursor) != nil || cursor.Filter != filterKey || cursor.Offset < 0 || cursor.End < cursor.Offset || cursor.End > info.Size() {
			return nil, errors.New("invalid, changed-filter or expired audit cursor")
		}
	}
	page := AuditPage{Entries: []AuditEntry{}, SnapshotBytes: cursor.End, Health: s.auditHealthLocked()}
	reader := bufio.NewReaderSize(io.NewSectionReader(f, cursor.Offset, cursor.End-cursor.Offset), auditLineLimit)
	for cursor.Offset < cursor.End && page.ScannedBytes < auditScanLimit && len(page.Entries) < input.Limit {
		line, e := reader.ReadSlice('\n')
		if e != nil || len(line) > auditLineLimit {
			return nil, fmt.Errorf("audit record incomplete or oversized at byte %d; no records skipped", cursor.Offset)
		}
		if page.ScannedBytes+int64(len(line)) > auditScanLimit {
			break
		}
		var row AuditEntry
		if _, e = jsonvalue.Decode(line); e != nil {
			return nil, fmt.Errorf("invalid audit JSON at byte %d; no records skipped", cursor.Offset)
		}
		if json.Unmarshal(line, &row) != nil || row.At.IsZero() || row.Operation == "" {
			return nil, fmt.Errorf("invalid audit record at byte %d; no records skipped", cursor.Offset)
		}
		row.Offset = cursor.Offset
		cursor.Offset += int64(len(line))
		page.ScannedBytes += int64(len(line))
		if input.Account != "" && row.AccountID != input.Account || input.Principal != "" && row.Principal != input.Principal || input.Operation != "" && row.Operation != input.Operation || input.Success != nil && (row.Success == nil || *row.Success != *input.Success) {
			continue
		}
		page.Entries = append(page.Entries, row)
	}
	page.HasMore = cursor.Offset < cursor.End
	if page.HasMore {
		raw, _ := json.Marshal(cursor)
		mac := hmac.New(sha256.New, s.auditCursorKey)
		mac.Write(raw)
		page.Next = base64.RawURLEncoding.EncodeToString(raw) + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	}
	return page, nil
}
