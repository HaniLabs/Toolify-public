package nativebroker

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func request(s *Server, token, body string) (int, string, error) {
	r, _ := http.NewRequest("POST", s.URL+"/v1/call", strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+token)
	response, err := http.DefaultClient.Do(r)
	if err != nil {
		return 0, "", err
	}
	defer response.Body.Close()
	raw, _ := io.ReadAll(response.Body)
	return response.StatusCode, string(raw), nil
}
func TestCapabilityBudgetAndProtectedAudit(t *testing.T) {
	var count atomic.Int32
	s, err := Start(context.Background(), []Operation{{ID: "device.read", ReadOnly: true, MaxCalls: 1, Handle: func(ctx context.Context, args json.RawMessage) (json.RawMessage, error) {
		count.Add(1)
		return json.RawMessage(`{"value":23}`), nil
	}}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	body := `{"operation":"device.read","arguments":{"private_input":"test-secret"}}`
	if code, _, _ := request(s, "wrong", body); code != 401 {
		t.Fatal(code)
	}
	if code, _, _ := request(s, s.Token, body); code != 200 {
		t.Fatal(code)
	}
	if code, _, _ := request(s, s.Token, body); code != 403 {
		t.Fatal(code)
	}
	report := s.Report()
	raw, _ := json.Marshal(report)
	if count.Load() != 1 || !report.Failed || report.Calls["device.read"] != 1 || strings.Contains(string(raw), "test-secret") || strings.Contains(string(raw), s.Token) {
		t.Fatal(report)
	}
}
func TestStrictRequestAndCallbackFailures(t *testing.T) {
	for _, body := range []string{`{"operation":"device.read","arguments":{},"shell":"id"}`, `{"operation":"device.read","arguments":{}} {}`, `{"operation":"device.read"}`, `{"operation":"unknown","arguments":{}}`, strings.Repeat("x", 32769)} {
		called := false
		s, err := Start(context.Background(), []Operation{{ID: "device.read", ReadOnly: true, MaxCalls: 1, Handle: func(context.Context, json.RawMessage) (json.RawMessage, error) { called = true; return nil, nil }}})
		if err != nil {
			t.Fatal(err)
		}
		code, _, _ := request(s, s.Token, body)
		s.Close()
		if code == 200 || called || !s.Report().Failed {
			t.Fatal(code, called)
		}
	}
	for _, result := range []json.RawMessage{nil, json.RawMessage(`invalid`), json.RawMessage(`"` + strings.Repeat("x", MaxPayload) + `"`)} {
		s, _ := Start(context.Background(), []Operation{{ID: "device.read", ReadOnly: true, MaxCalls: 1, Handle: func(context.Context, json.RawMessage) (json.RawMessage, error) { return result, nil }}})
		code, _, _ := request(s, s.Token, `{"operation":"device.read","arguments":{}}`)
		s.Close()
		if code != 502 || !s.Report().Failed {
			t.Fatal(code)
		}
	}
	s, _ := Start(context.Background(), []Operation{{ID: "device.read", ReadOnly: true, MaxCalls: 1, Handle: func(context.Context, json.RawMessage) (json.RawMessage, error) {
		return nil, errors.New("private adapter credentials")
	}}})
	defer s.Close()
	_, body, _ := request(s, s.Token, `{"operation":"device.read","arguments":{}}`)
	if strings.Contains(body, "credentials") {
		t.Fatal("adapter error leaked")
	}
}
func TestCloseCancelsAndJoinsSerialCallbacks(t *testing.T) {
	entered := make(chan struct{})
	exited := make(chan struct{})
	var calls atomic.Int32
	s, err := Start(context.Background(), []Operation{{ID: "device.read", ReadOnly: true, MaxCalls: 2, Handle: func(ctx context.Context, _ json.RawMessage) (json.RawMessage, error) {
		calls.Add(1)
		close(entered)
		<-ctx.Done()
		close(exited)
		return nil, ctx.Err()
	}}})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); request(s, s.Token, `{"operation":"device.read","arguments":{}}`) }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("callback not entered")
	}
	go func() { defer wg.Done(); request(s, s.Token, `{"operation":"device.read","arguments":{}}`) }()
	deadline := time.Now().Add(time.Second)
	for s.Report().Calls["device.read"] != 2 {
		if time.Now().After(deadline) {
			t.Fatal("second request not admitted")
		}
		time.Sleep(time.Millisecond)
	}
	s.Close()
	wg.Wait()
	select {
	case <-exited:
	default:
		t.Fatal("close returned before callback")
	}
	if calls.Load() != 1 || len(s.Report().Events) != 2 || !s.Report().Failed {
		t.Fatal(s.Report())
	}
}
func TestRejectsMutableOrDuplicateAuthority(t *testing.T) {
	fn := func(context.Context, json.RawMessage) (json.RawMessage, error) { return []byte(`{}`), nil }
	for _, ops := range [][]Operation{nil, {{ID: "device.read", MaxCalls: 1, Handle: fn}}, {{ID: "device.read", ReadOnly: true, MaxCalls: 1, Handle: fn}, {ID: "device.read", ReadOnly: true, MaxCalls: 1, Handle: fn}}} {
		if s, err := Start(context.Background(), ops); err == nil {
			s.Close()
			t.Fatal("bad authority admitted")
		}
	}
}
