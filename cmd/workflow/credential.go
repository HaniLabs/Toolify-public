package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/broker"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/service"
)

func importCredentialFile(ctx context.Context, endpoint, owner, account, source string, revision uint64, lifetime int) (json.RawMessage, error) {
	if runtime.GOOS == "windows" {
		return nil, errors.New("private credential input needs validated Windows ACL handling")
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" || net.ParseIP(u.Hostname()) == nil || !net.ParseIP(u.Hostname()).IsLoopback() {
		return nil, errors.New("credential-import requires an exact literal-loopback HTTP service URL")
	}
	if account == "" || source == "" || revision == 0 || lifetime < 1 || lifetime > 7776000 {
		return nil, errors.New("credential-import requires --account, --secret-file, --expected-revision and valid --expires-in")
	}
	before, err := os.Lstat(source)
	if err != nil || !before.Mode().IsRegular() || before.Mode().Perm()&0077 != 0 {
		return nil, errors.New("credential source must be a private regular file, without group/other permissions or symlinks")
	}
	file, err := os.Open(source)
	if err != nil {
		return nil, errors.New("cannot read private credential file")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !os.SameFile(before, info) || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("credential file changed during open")
	}
	raw, err := io.ReadAll(io.LimitReader(file, 4099))
	if err != nil || len(raw) > 4098 {
		return nil, errors.New("credential file is unavailable or too large")
	}
	secret := strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")
	if !broker.ValidBearer(secret) {
		return nil, errors.New("credential file must contain one 16..4096 byte bearer token, optionally followed by a newline")
	}
	body, _ := json.Marshal(service.Request{Operation: "account.credential.import", Arguments: map[string]any{"account_id": account, "expected_revision": revision, "expires_in_seconds": lifetime, "secret": secret}})
	req, err := http.NewRequestWithContext(ctx, "POST", endpoint+"/v1/call", bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("cannot construct local credential import")
	}
	req.Header.Set("Authorization", "Bearer "+owner)
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	response, err := client.Do(req)
	if err != nil {
		return nil, errors.New("credential import response unavailable; inspect account.credential.status before retrying")
	}
	defer response.Body.Close()
	var value struct {
		Result json.RawMessage `json:"result"`
		Error  string          `json:"error"`
	}
	if json.NewDecoder(io.LimitReader(response.Body, 65536)).Decode(&value) != nil {
		return nil, errors.New("credential import response invalid; inspect credential status")
	}
	if response.StatusCode != http.StatusOK {
		return nil, errors.New(broker.ScrubBearer(value.Error, secret))
	}
	// Even an unexpected local response must not echo the imported value.
	return json.RawMessage(broker.ScrubBearer(string(value.Result), secret)), nil
}
