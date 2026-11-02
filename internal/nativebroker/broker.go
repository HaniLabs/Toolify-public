// Package nativebroker exposes host-selected application operations to a saved
// Go process. It owns no device, command interpreter, credentials or UI control.
package nativebroker

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"regexp"
	"sync"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/brokerlisten"
)

const MaxPayload = 1 << 20

var operationID = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,63}$`)

func ValidID(id string) bool { return operationID.MatchString(id) }

// Handle must honor cancellation, validate its domain-specific input, and return
// only data authorized for this workflow. Implementations are trusted adapters.
type Operation struct {
	ReadOnly bool
	ID       string
	MaxCalls int
	Handle   func(context.Context, json.RawMessage) (json.RawMessage, error)
}
type Event struct {
	Operation string    `json:"operation"`
	State     string    `json:"state"`
	Bytes     int       `json:"bytes"`
	Started   time.Time `json:"started"`
	Ended     time.Time `json:"ended"`
}
type Report struct {
	Calls  map[string]int `json:"calls"`
	Events []Event        `json:"events"`
	Failed bool           `json:"failed"`
}
type Server struct {
	URL, Token string
	Socket     string
	host       string
	endpoint   *brokerlisten.Endpoint
	http       *http.Server
	listener   net.Listener
	ctx        context.Context
	cancel     context.CancelFunc
	mu         sync.Mutex
	operations map[string]Operation
	report     Report
	total      int
	pending    int
	closing    bool
	handlers   sync.WaitGroup
	serial     chan struct{}
	once       sync.Once
}

func Start(ctx context.Context, ops []Operation) (*Server, error) { return start(ctx, ops, false) }

func StartUnix(ctx context.Context, ops []Operation) (*Server, error) { return start(ctx, ops, true) }

func start(ctx context.Context, ops []Operation, unix bool) (*Server, error) {
	if len(ops) < 1 || len(ops) > 32 {
		return nil, errors.New("native authority requires 1..32 operations")
	}
	registered := map[string]Operation{}
	for _, op := range ops {
		if !op.ReadOnly || !ValidID(op.ID) || op.MaxCalls < 1 || op.MaxCalls > 32 || op.Handle == nil {
			return nil, errors.New("invalid native operation authority")
		}
		if _, ok := registered[op.ID]; ok {
			return nil, errors.New("duplicate native operation")
		}
		registered[op.ID] = op
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	endpoint, err := brokerlisten.Open(unix)
	if err != nil {
		return nil, err
	}
	listener := endpoint.Listener
	ctx, cancel := context.WithCancel(ctx)
	s := &Server{URL: endpoint.URL, Socket: endpoint.Socket, host: endpoint.Host, endpoint: endpoint, Token: hex.EncodeToString(nonce), listener: listener, ctx: ctx, cancel: cancel, operations: registered, report: Report{Calls: map[string]int{}, Events: []Event{}}, serial: make(chan struct{}, 1)}
	s.http = &http.Server{Handler: http.HandlerFunc(s.serve), ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 125 * time.Second, MaxHeaderBytes: 8192}
	go s.http.Serve(listener)
	return s, nil
}
func (s *Server) Close() {
	s.once.Do(func() {
		s.mu.Lock()
		s.closing = true
		s.cancel()
		s.mu.Unlock()
		s.http.Close()
		s.handlers.Wait()
		s.endpoint.Remove()
	})
}
func (s *Server) Report() Report {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := Report{Calls: map[string]int{}, Events: append([]Event{}, s.report.Events...), Failed: s.report.Failed}
	for k, v := range s.report.Calls {
		r.Calls[k] = v
	}
	return r
}
func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != "POST" || r.URL.Path != "/v1/call" || r.URL.RawQuery != "" || r.Host != s.host || r.Header.Get("Origin") != "" {
		http.Error(w, "native endpoint unavailable", 404)
		return
	}
	if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+s.Token)) != 1 {
		http.Error(w, "native capability required", 401)
		return
	}
	s.mu.Lock()
	if s.closing || s.ctx.Err() != nil {
		s.mu.Unlock()
		http.Error(w, "native runtime closed", 503)
		return
	}
	if s.pending >= 32 {
		s.report.Failed = true
		s.mu.Unlock()
		http.Error(w, "native concurrency budget exhausted", 429)
		return
	}
	s.pending++
	s.handlers.Add(1)
	s.mu.Unlock()
	defer func() { s.mu.Lock(); s.pending--; s.mu.Unlock(); s.handlers.Done() }()
	ctx, cancel := context.WithCancel(s.ctx)
	stop := context.AfterFunc(r.Context(), cancel)
	defer func() { stop(); cancel() }()
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32768))
	decoder.DisallowUnknownFields()
	var request struct {
		Operation string          `json:"operation"`
		Arguments json.RawMessage `json:"arguments"`
	}
	err := decoder.Decode(&request)
	var extra any
	if err != nil || decoder.Decode(&extra) != io.EOF || len(request.Arguments) == 0 || !json.Valid(request.Arguments) {
		s.fail()
		http.Error(w, "bounded native operation and arguments required", 400)
		return
	}
	s.mu.Lock()
	op, ok := s.operations[request.Operation]
	if !ok || s.total >= 32 || s.report.Calls[request.Operation] >= op.MaxCalls {
		s.report.Failed = true
		s.mu.Unlock()
		http.Error(w, "native operation unavailable or budget exhausted", 403)
		return
	}
	s.total++
	s.report.Calls[op.ID]++
	s.mu.Unlock()
	event := Event{Operation: op.ID, State: "failed", Started: time.Now().UTC()}
	defer func() {
		event.Ended = time.Now().UTC()
		s.mu.Lock()
		s.report.Events = append(s.report.Events, event)
		if event.State != "completed" {
			s.report.Failed = true
		}
		s.mu.Unlock()
	}()
	// Native operations share a single runtime; serialize callbacks even when
	// untrusted Go code issues requests concurrently. Queued calls consume budget.
	select {
	case s.serial <- struct{}{}:
		defer func() { <-s.serial }()
	case <-ctx.Done():
		http.Error(w, "native operation canceled", 409)
		return
	}
	if ctx.Err() != nil {
		http.Error(w, "native operation canceled", 409)
		return
	}
	result, err := op.Handle(ctx, request.Arguments)
	if err != nil || ctx.Err() != nil {
		http.Error(w, "native operation failed", 502)
		return
	}
	if len(result) > MaxPayload || !json.Valid(result) {
		http.Error(w, "native result unavailable", 502)
		return
	}
	event.State = "completed"
	event.Bytes = len(result)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(struct {
		Result json.RawMessage `json:"result"`
	}{result})
}
func (s *Server) fail() { s.mu.Lock(); s.report.Failed = true; s.mu.Unlock() }
