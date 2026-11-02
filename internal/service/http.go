package service

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/jsonvalue"
)

type Request struct {
	Operation string         `json:"operation"`
	Arguments map[string]any `json:"arguments"`
}

// Validation performs multiple independently bounded workflow runs and fresh
// UI observations. Its batch budget must not equal one workflow's time limit.
// Cancellation of the HTTP request still cancels the batch; actions are not replayed.
func requestTimeout(operation string) time.Duration {
	if operation == "capture.start" || operation == "task.start" {
		return 390 * time.Second
	}
	if operation == "workflow.validate" {
		return 15 * time.Minute
	}
	return 2 * time.Minute
}

func (s *Service) Handler(tokens map[string]string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if !localRequest(r) {
			http.Error(w, `{"error":"local same-origin requests only"}`, 403)
			return
		}
		if serveConsole(w, r) {
			return
		}
		principal := ""
		header := r.Header.Get("Authorization")
		bearer := ""
		if strings.HasPrefix(header, "Bearer ") {
			bearer = strings.TrimPrefix(header, "Bearer ")
		}
		configuredOwner, acceptedOwner := s.ownerAuthentication(bearer)
		if acceptedOwner {
			principal = "owner"
		} else if strings.HasPrefix(bearer, ownerTokenPrefix) {
			// Owner credentials never fall back to legacy principal aliases.
		} else if strings.HasPrefix(bearer, managedTokenPrefix) {
			principal = s.managedPrincipal(bearer)
		} else if bearer != "" {
			for token, p := range tokens {
				if configuredOwner && p == "owner" {
					continue
				}
				if subtle.ConstantTimeCompare([]byte(token), []byte(bearer)) == 1 {
					principal = p
				}
			}
		}
		if principal == "" {
			http.Error(w, `{"error":"unauthorized"}`, 401)
			return
		}
		if r.Method != "POST" || r.URL.Path != "/v1/call" {
			http.Error(w, `{"error":"not found"}`, 404)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
		body, readErr := io.ReadAll(r.Body)
		if readErr != nil || jsonvalue.CheckUnique(body) != nil {
			http.Error(w, `{"error":"invalid request"}`, 400)
			return
		}
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.UseNumber()
		dec.DisallowUnknownFields()
		var req Request
		if e := dec.Decode(&req); e != nil {
			http.Error(w, `{"error":"invalid request"}`, 400)
			return
		}
		var extra any
		if e := dec.Decode(&extra); e != io.EOF {
			http.Error(w, `{"error":"trailing request data"}`, 400)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), requestTimeout(req.Operation))
		defer cancel()
		v, e := s.Call(ctx, principal, req.Operation, req.Arguments)
		if e != nil {
			w.WriteHeader(422)
			json.NewEncoder(w).Encode(map[string]any{"error": e.Error()})
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"result": v})
	})
}
func Remote(ctx context.Context, endpoint, token, op string, args map[string]any) (json.RawMessage, error) {
	b, _ := json.Marshal(Request{op, args})
	req, e := http.NewRequestWithContext(ctx, "POST", endpoint+"/v1/call", strings.NewReader(string(b)))
	if e != nil {
		return nil, e
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: requestTimeout(op) + 5*time.Second}
	r, e := client.Do(req)
	if e != nil {
		return nil, e
	}
	defer r.Body.Close()
	var resp struct {
		Result json.RawMessage `json:"result"`
		Error  string          `json:"error"`
	}
	if e = json.NewDecoder(io.LimitReader(r.Body, 8<<20)).Decode(&resp); e != nil {
		return nil, e
	}
	if r.StatusCode != 200 {
		return nil, errors.New(resp.Error)
	}
	return resp.Result, nil
}
