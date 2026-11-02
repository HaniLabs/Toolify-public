package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/service"
)

// Reserve a new private destination before asking the service to issue a token.
// Only metadata reaches stdout; an unsaved known token is revoked on failure.
func createTokenFile(ctx context.Context, endpoint, owner, principal, label string, lifetime int, destination string) (metadata json.RawMessage, err error) {
	if runtime.GOOS == "windows" {
		return nil, errors.New("private token-file issuance requires validated Windows ACL handling; not implemented")
	}
	if destination == "" {
		return nil, errors.New("token-create requires --out; the secret is never printed")
	}
	u, e := url.Parse(endpoint)
	if e != nil || u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" || (u.Hostname() != "localhost" && (net.ParseIP(u.Hostname()) == nil || !net.ParseIP(u.Hostname()).IsLoopback())) {
		return nil, errors.New("token-create requires an exact local HTTP service URL")
	}
	path, e := filepath.Abs(destination)
	if e != nil {
		return nil, e
	}
	file, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return nil, fmt.Errorf("reserve private token file: %w", e)
	}
	saved := false
	id := ""
	defer func() {
		file.Close()
		if !saved {
			os.Remove(path)
			if id != "" {
				cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				if _, revokeErr := service.Remote(cleanup, endpoint, owner, "principal.token.revoke", map[string]any{"token_id": id}); revokeErr != nil {
					err = errors.Join(err, fmt.Errorf("could not revoke unsaved token %s; inspect token metadata and revoke it", id))
				}
			}
		}
	}()
	raw, e := service.Remote(ctx, endpoint, owner, "principal.token.create", map[string]any{"principal": principal, "label": label, "expires_in_seconds": lifetime})
	if e != nil {
		return nil, fmt.Errorf("token issuance failed; after an interrupted response inspect token metadata before retrying: %w", e)
	}
	var result struct {
		Token    string          `json:"token"`
		Metadata json.RawMessage `json:"metadata"`
	}
	if e = json.Unmarshal(raw, &result); e != nil {
		return nil, e
	}
	var summary struct {
		ID string `json:"id"`
	}
	if e = json.Unmarshal(result.Metadata, &summary); e != nil {
		return nil, e
	}
	id = summary.ID
	if id == "" || len(result.Token) != 101 {
		return nil, errors.New("invalid token issuance response; inspect token metadata")
	}
	if _, e = file.WriteString(result.Token + "\n"); e != nil {
		return nil, e
	}
	if e = file.Sync(); e != nil {
		return nil, e
	}
	if e = file.Close(); e != nil {
		return nil, e
	}
	dir, e := os.Open(filepath.Dir(path))
	if e != nil {
		return nil, e
	}
	e = dir.Sync()
	dir.Close()
	if e != nil {
		return nil, e
	}
	saved = true
	return result.Metadata, nil
}
