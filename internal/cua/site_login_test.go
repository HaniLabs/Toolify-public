package cua

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/keyvault"
)

type loginInput struct{ bytes.Buffer }

func (*loginInput) Close() error { return nil }

// Protocol fixture only: fake readiness and MCP bytes do not prove approval or
// password delivery by a live provider. The actual verifier tests empty refusal.
func TestSiteLoginOuterToolAndOwnedBinding(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("readiness adapter measured on macOS")
	}
	for _, mutate := range []bool{false, true} {
		t.Run(map[bool]string{false: "bound", true: "changed-tab"}[mutate], func(t *testing.T) {
			home := t.TempDir()
			if e := os.Chmod(home, 0700); e != nil {
				t.Fatal(e)
			}
			cli := filepath.Join(home, "cua-fixture")
			body := `#!/bin/sh
test "$1" = --json && test "$2" = keyvault && test "$3" = status || exit 1
printf '%s' '{"version":"0.7.0","initialized":true,"unlocked":true,"disabled":false,"server_verified":true,"caller_first_party":true}'
`
			if e := os.WriteFile(cli, []byte(body), 0700); e != nil {
				t.Fatal(e)
			}
			input := &loginInput{}
			wire := `{"id":1,"result":{"structuredContent":{"status":"pending","request_id":"request-1","space":"direct:127.0.0.1:3210","url":"https://example.test/login"}}}` + "\n" + `{"id":2,"result":{"structuredContent":{"status":"filled","space":"direct:127.0.0.1:3210","origin":"https://example.test","session":"session-1","target_id":"target-1","tab_id":"tab-1","submitted":false}}}` + "\n"
			c := &Client{space: "direct:127.0.0.1:3210", loginProvider: keyvault.Config{Binary: cli, Home: home}, in: input, out: bufio.NewScanner(strings.NewReader(wire))}
			b := &Browser{Client: c, Session: "session-1", TargetID: "target-1", TabID: "tab-1"}
			l, e := b.NewSiteLogin("account", "revision", "https://example.test/login", "owner", func(keyvault.LoginAttempt) error { return nil })
			if e != nil {
				t.Fatal(e)
			}
			if mutate {
				b.TabID = "foreign-tab"
			}
			v, e := l.Begin(context.Background())
			if mutate {
				if e == nil || input.Len() != 0 || v.Phase != "uncertain" || v.FailureReason != "binding_mismatch" {
					t.Fatal(v, e)
				}
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			v, e = l.ContinueAfterUserApproval(context.Background())
			if e != nil || v.Phase != "filled-unverified" || v.Submitted || v.IdentityVerified {
				t.Fatal(v, e)
			}
			lines := strings.Split(strings.TrimSpace(input.String()), "\n")
			if len(lines) != 2 {
				t.Fatal("unexpected dispatch count")
			}
			for i, line := range lines {
				var m struct {
					Method string `json:"method"`
					Params struct {
						Name string         `json:"name"`
						Args map[string]any `json:"arguments"`
					} `json:"params"`
				}
				if json.Unmarshal([]byte(line), &m) != nil {
					t.Fatal("invalid request")
				}
				a := m.Params.Args
				if m.Method != "tools/call" || m.Params.Name != "request_site_login" || a["space"] != c.space || a["session"] != b.Session || a["target_id"] != b.TargetID || a["tab_id"] != b.TabID || a["agent"] != "owner" || a["url"] != "https://example.test/login" || a["relay_plaintext_ack"] != false {
					t.Fatal("owned binding not carried through outer tool")
				}
				if (i == 0 && a["request_id"] != nil) || (i == 1 && a["request_id"] != "request-1") {
					t.Fatal("request identity changed")
				}
			}
		})
	}
}

func TestSiteLoginResultFailureProjection(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  string
		want keyvault.LoginFailure
	}{
		{"tool error", `{"isError":true,"content":[{"type":"text","text":"private provider secret"}]}`, keyvault.LoginProviderRefused},
		{"structured refusal", `{"structuredContent":{"effect":"refused","error":{"code":"private-code","message":"private-secret"}}}`, keyvault.LoginProviderRefused},
		{"invalid flag", `{"isError":"private-secret"}`, keyvault.LoginResponseInvalid},
		{"duplicate envelope", `{"isError":true,"isError":false}`, keyvault.LoginResponseInvalid},
		{"duplicate binding", `{"structuredContent":{"space":"wrong","space":"owned"}}`, keyvault.LoginResponseInvalid},
		{"duplicate text binding", `{"content":[{"type":"text","text":"{\"space\":\"wrong\",\"space\":\"owned\"}"}]}`, keyvault.LoginResponseInvalid},
		{"no result", `{"content":[{"type":"image","data":"private-pixels"}]}`, keyvault.LoginResponseInvalid},
		{"bad structured result", `{"structuredContent":[{"status":"filled"}]}`, keyvault.LoginResponseInvalid},
		{"bad first text", `{"content":[{"type":"text","text":"not json"},{"type":"text","text":"{\"status\":\"filled\"}"}]}`, keyvault.LoginResponseInvalid},
		{"trailing json", `{} {}`, keyvault.LoginResponseInvalid},
		{"oversized", strings.Repeat(" ", 32769), keyvault.LoginResponseInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := siteLoginResult([]byte(tc.raw))
			if len(raw) != 0 || !errors.Is(err, tc.want) || strings.Contains(err.Error(), "private") {
				t.Fatal("unsafe or wrong failure", err)
			}
		})
	}
	for _, raw := range []string{`{"structuredContent":{"status":"pending"}}`, `{"content":[{"type":"text","text":"{\"status\":\"pending\"}"}]}`} {
		decoded, err := siteLoginResult([]byte(raw))
		if err != nil || string(decoded) != `{"status":"pending"}` {
			t.Fatal("supported result refused", err)
		}
	}
}
