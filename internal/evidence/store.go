// Package evidence owns the durable, account-scoped event journal and protected raw artifacts.
package evidence

import (
	"bufio"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

type Link struct {
	ActionID string `json:"action_id"`
	Basis    string `json:"basis"`
	Status   string `json:"status"`
}
type Clock struct {
	Source        string    `json:"source"`
	Value         float64   `json:"value"`
	Unit          string    `json:"unit"`
	Normalized    time.Time `json:"normalized"`
	Basis         string    `json:"basis"`
	UncertaintyMS float64   `json:"uncertainty_ms"`
}
type TargetCoverage struct {
	ParentTargetID  string            `json:"parent_target_id,omitempty"`
	ParentSessionID string            `json:"parent_session_id,omitempty"`
	Depth           int               `json:"depth,omitempty"`
	TargetID        string            `json:"target_id"`
	SessionID       string            `json:"session_id"`
	Type            string            `json:"type"`
	State           string            `json:"state"`
	Modules         map[string]string `json:"modules"`
	Events          int               `json:"events"`
	Dropped         int               `json:"dropped"`
	Missing         map[string]uint64 `json:"missing"`
}
type Coverage struct {
	Targets     []TargetCoverage  `json:"targets,omitempty"`
	Modules     map[string]string `json:"modules,omitempty"`
	Missing     map[string]uint64 `json:"missing,omitempty"`
	Collector   string            `json:"collector"`
	Started     time.Time         `json:"started"`
	Stopped     time.Time         `json:"stopped,omitempty"`
	Events      int               `json:"events"`
	Dropped     int               `json:"dropped"`
	Limitations []string          `json:"limitations"`
}
type Event struct {
	TargetID      string         `json:"target_id,omitempty"`
	TargetType    string         `json:"target_type,omitempty"`
	SessionID     string         `json:"session_id,omitempty"`
	ID            string         `json:"id"`
	RunID         string         `json:"run_id"`
	AccountID     string         `json:"account_id"`
	EnvironmentID string         `json:"environment_id"`
	Sequence      uint64         `json:"sequence"`
	Kind          string         `json:"kind"`
	RequestID     string         `json:"request_id,omitempty"`
	ProcessID     int            `json:"process_id,omitempty"`
	ThreadID      int            `json:"thread_id,omitempty"`
	Received      time.Time      `json:"received"`
	Clock         Clock          `json:"clock"`
	Links         []Link         `json:"links,omitempty"`
	Data          map[string]any `json:"data"`
	Artifact      string         `json:"protected_artifact,omitempty"`
}
type Query struct {
	TargetID  string `json:"target_id"`
	SessionID string `json:"session_id"`
	RunID     string `json:"run_id"`
	ActionID  string `json:"action_id"`
	Kind      string `json:"kind"`
	RequestID string `json:"request_id"`
	URL       string `json:"url"`
	After     uint64 `json:"after"`
	Limit     int    `json:"limit"`
	ProcessID int    `json:"process_id"`
	Resource  string `json:"resource"`
}
type Store struct {
	mu          sync.Mutex
	root        string
	aead        cipher.AEAD
	keys        *keyRing
	legacy      []byte
	index       map[indexKey][]int
	events      []Event // Indexed headers only; Data lives in the authoritative journal.
	records     []journalRecord
	journalSize int64
	seq         uint64
}

var safeID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$`)

func ValidID(s string) bool { return safeID.MatchString(s) }
func ID() string {
	b := make([]byte, 16)
	if _, e := rand.Read(b); e != nil {
		panic(e)
	}
	return hex.EncodeToString(b)
}
func New(root string) (*Store, error) {
	if e := os.MkdirAll(filepath.Join(root, "raw"), 0700); e != nil {
		return nil, e
	}
	s := &Store{root: root}
	e := s.loadKeys()
	if e != nil {
		return nil, e
	}
	if e = s.readSequence(); e != nil {
		return nil, e
	}
	f, e := os.OpenFile(filepath.Join(root, "events.jsonl"), os.O_RDWR, 0600)
	if os.IsNotExist(e) {
		if e = s.writeSequence(); e != nil {
			return nil, e
		}
		if e = s.gcLocked(); e != nil {
			return nil, e
		}
		return s, nil
	}
	if e != nil {
		return nil, e
	}
	defer f.Close()
	committed, tail, e := journalTail(f)
	if e != nil {
		return nil, e
	}
	scanner := bufio.NewScanner(io.LimitReader(f, committed))
	scanner.Buffer(make([]byte, 4096), (4<<20)+2)
	scanner.Split(journalLines)
	for scanner.Scan() {
		var v Event
		if len(scanner.Bytes()) > (4<<20)+1 {
			return nil, errors.New("evidence journal event exceeds limit")
		}
		if e = json.Unmarshal(scanner.Bytes(), &v); e != nil {
			return nil, fmt.Errorf("corrupt evidence journal: %w", e)
		}
		if !ValidID(v.ID) || !ValidID(v.RunID) || !ValidID(v.AccountID) || !ValidID(v.EnvironmentID) || v.Sequence == 0 || len(s.events) > 0 && v.Sequence <= s.events[len(s.events)-1].Sequence {
			return nil, errors.New("corrupt evidence journal: invalid scope or non-increasing sequence")
		}
		s.remember(v, scanner.Bytes())
		if v.Sequence > s.seq {
			s.seq = v.Sequence
		}
	}
	if e = scanner.Err(); e != nil {
		return nil, e
	}
	if len(tail) > 0 {
		if e = s.quarantineTail(f, committed, tail); e != nil {
			return nil, e
		}
	}
	if e = s.writeSequence(); e != nil {
		return nil, e
	}
	if e = s.gcLocked(); e != nil {
		return nil, e
	}
	return s, nil
}
func (s *Store) Append(v Event, raw []byte) (Event, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !ValidID(v.RunID) || !ValidID(v.AccountID) || !ValidID(v.EnvironmentID) {
		return v, errors.New("invalid evidence scope")
	}
	v.ID = ID()
	if s.seq == ^uint64(0) {
		return v, errors.New("evidence sequence exhausted")
	}
	s.seq++
	if e := s.writeSequence(); e != nil {
		return v, e
	}
	v.Sequence = s.seq
	v.Received = time.Now().UTC()
	if v.Clock.Source == "" {
		v.Clock = Clock{Source: "host-receive", Value: float64(v.Received.UnixNano()) / 1e9, Unit: "unix-seconds", Normalized: v.Received, Basis: "ingestion time; no independent source clock supplied", UncertaintyMS: -1}
	}
	if v.Data == nil {
		v.Data = map[string]any{}
	}
	v.Data = Redact(v.Data).(map[string]any)
	if len(raw) > 0 {
		if len(raw) > 4<<20 {
			return v, errors.New("raw artifact exceeds 4 MiB")
		}
		sum := sha256.Sum256(raw)
		v.Artifact = hex.EncodeToString(sum[:]) + "-" + v.ID
		aad := []byte(v.AccountID + "/" + v.RunID + "/" + v.Artifact)
		sealed, e := s.seal(raw, aad)
		if e != nil {
			return v, e
		}
		if e := os.WriteFile(filepath.Join(s.root, "raw", v.Artifact), sealed, 0600); e != nil {
			return v, e
		}
	}
	b, e := json.Marshal(v)
	if e != nil {
		return v, e
	}
	if len(b) > 4<<20 {
		return v, errors.New("public evidence event exceeds 4 MiB")
	}
	f, e := os.OpenFile(filepath.Join(s.root, "events.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if e != nil {
		return v, e
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil {
		return v, e
	}
	if info.Size() != s.journalSize {
		return v, errors.New("evidence journal size changed; restart recovery required")
	}
	line := append(b, '\n')
	if _, e = f.Write(line); e != nil {
		return v, e
	}
	if e = f.Sync(); e != nil {
		return v, e
	}
	// Decode the committed bytes so caller-owned maps and links cannot mutate
	// the journal view or invalidate postings after Append returns.
	var stored Event
	if e = json.Unmarshal(b, &stored); e != nil {
		return v, e
	}
	s.remember(stored, line)
	return v, nil
}
func (s *Store) Search(account string, q Query) ([]Event, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	limit := q.Limit
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	out := []Event{}
	candidates := s.candidates(account, q)
	f, err := s.openJournal()
	if err != nil {
		return nil, err
	}
	if f != nil {
		defer f.Close()
	}
	for _, pos := range candidates {
		if !matchesHeader(s.events[pos], account, q) {
			continue
		}
		v, err := s.readEvent(f, pos)
		if err != nil {
			return nil, err
		}
		if !matches(v, account, q) {
			continue
		}
		out = append(out, v)
		if len(out) == limit {
			break
		}
	}
	return out, nil
}
func matchesHeader(v Event, account string, q Query) bool {
	q.URL = ""
	return matches(v, account, q)
}
func matches(v Event, account string, q Query) bool {
	if v.AccountID != account || v.Sequence <= q.After || q.RunID != "" && v.RunID != q.RunID || q.Kind != "" && v.Kind != q.Kind || q.RequestID != "" && v.RequestID != q.RequestID {
		return false
	}
	if q.TargetID != "" && v.TargetID != q.TargetID || q.SessionID != "" && v.SessionID != q.SessionID {
		return false
	}
	if q.ProcessID != 0 && v.ProcessID != q.ProcessID {
		return false
	}
	if q.Resource != "" && v.Artifact != q.Resource {
		return false
	}
	if q.ActionID != "" {
		ok := false
		for _, l := range v.Links {
			ok = ok || l.ActionID == q.ActionID
		}
		if !ok {
			return false
		}
	}
	if q.URL != "" {
		u, _ := v.Data["url"].(string)
		if v.Kind == "network.http.flow" {
			u, _ = v.Data["origin"].(string)
		}
		if !strings.Contains(u, q.URL) {
			return false
		}
	}
	return true
}

func (s *Store) Raw(account, run, artifact string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	found := -1
	for _, pos := range s.candidates(account, Query{RunID: run, Resource: artifact}) {
		v := s.events[pos]
		if v.AccountID == account && v.RunID == run && v.Artifact == artifact {
			found = pos
			break
		}
	}
	if found < 0 {
		return nil, errors.New("artifact unavailable in scope")
	}
	f, err := s.openJournal()
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if _, err = s.readEvent(f, found); err != nil {
		return nil, err
	}
	b, e := os.ReadFile(filepath.Join(s.root, "raw", artifact))
	if e != nil {
		return nil, e
	}
	raw, _, err := s.open(b, []byte(account+"/"+run+"/"+artifact))
	return raw, err
}
func (s *Store) DeleteRun(account, run string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.rewriteJournal(func(v Event) (Event, bool) { return v, !(v.AccountID == account && v.RunID == run) }); err != nil {
		return err
	}
	return s.gcLocked()
}
func sensitive(k string) bool {
	k = strings.ToLower(k)
	for _, s := range []string{"password", "passwd", "secret", "token", "authorization", "cookie", "api_key", "apikey", "credential", "session", "csrf"} {
		if strings.Contains(k, s) {
			return true
		}
	}
	return false
}

var bearer = regexp.MustCompile(`(?i)bearer\s+[a-zA-Z0-9._~+/=-]+`)

func Redact(v any) any {
	switch x := v.(type) {
	case map[string]any:
		r := map[string]any{}
		for k, v := range x {
			if sensitive(k) {
				r[k] = "[REDACTED]"
			} else {
				r[k] = Redact(v)
			}
		}
		return r
	case []any:
		r := make([]any, len(x))
		for i, v := range x {
			r[i] = Redact(v)
		}
		return r
	case string:
		var inner any
		if decodeRedactionJSON(x, &inner) == nil {
			switch inner.(type) {
			case map[string]any, []any:
				b, _ := json.Marshal(Redact(inner))
				return string(b)
			}
		}
		if u, e := url.Parse(x); e == nil && u.Host != "" {
			u.User = nil
			q := u.Query()
			for k := range q {
				if sensitive(k) {
					q.Set(k, "[REDACTED]")
				}
			}
			u.RawQuery = q.Encode()
			u.Fragment = ""
			x = u.String()
		}
		return bearer.ReplaceAllString(x, "Bearer [REDACTED]")
	default:
		b, e := json.Marshal(v)
		if e == nil {
			var n any
			if decodeRedactionJSON(string(b), &n) == nil {
				switch n.(type) {
				case map[string]any, []any:
					return Redact(n)
				}
			}
		}
		return v
	}
}
func CopyBounded(w io.Writer, r io.Reader, limit int64) error {
	n, e := io.Copy(w, io.LimitReader(r, limit+1))
	if n > limit {
		return errors.New("size limit exceeded")
	}
	return e
}

// Redaction may reserialize embedded JSON, but must not round its numeric tokens.
func decodeRedactionJSON(raw string, out any) error {
	d := json.NewDecoder(strings.NewReader(raw))
	d.UseNumber()
	if err := d.Decode(out); err != nil {
		return err
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		return errors.New("more than one JSON value")
	}
	return nil
}
