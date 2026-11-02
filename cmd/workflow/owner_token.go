package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/service"
)

func ownerFingerprint(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// The server writes its own private credential file. This client receives only
// metadata, never a replacement secret, and never retries an ambiguous rotation.
func maintainOwnerToken(ctx context.Context, endpoint, token, expected string, rotate bool) (json.RawMessage, error) {
	u, e := url.Parse(endpoint)
	if e != nil || u.Scheme != "http" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || net.ParseIP(u.Hostname()) == nil || !net.ParseIP(u.Hostname()).IsLoopback() {
		return nil, errors.New("owner token maintenance requires an exact literal-loopback HTTP service URL")
	}
	op := "owner.token.status"
	args := map[string]any{}
	if rotate {
		decoded, e := hex.DecodeString(expected)
		if e != nil || len(expected) != 64 || len(decoded) != 32 {
			return nil, errors.New("owner-token-rotate requires --expected-fingerprint from owner-token-status")
		}
		op = "owner.token.rotate"
		args["expected_fingerprint"] = expected
	}
	raw, _ := json.Marshal(service.Request{Operation: op, Arguments: args})
	req, e := http.NewRequestWithContext(ctx, "POST", endpoint+"/v1/call", bytes.NewReader(raw))
	if e != nil {
		return nil, e
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	response, e := client.Do(req)
	if e != nil {
		return nil, errors.New("owner token response unavailable; reload the service's private owner.token file and inspect status before retrying")
	}
	defer response.Body.Close()
	var reply struct {
		Result service.OwnerTokenStatus `json:"result"`
	}
	if response.StatusCode != http.StatusOK {
		return nil, errors.New("owner token operation refused; check the current credential, fingerprint and private file")
	}
	if json.NewDecoder(io.LimitReader(response.Body, 65536)).Decode(&reply) != nil || len(reply.Result.Fingerprint) != 64 {
		return nil, errors.New("owner token response invalid; reload the private file and inspect status")
	}
	return json.Marshal(reply.Result)
}
