package cua

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/jsonvalue"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/keyvault"
)

// NewSiteLogin binds one internal login attempt to this exact owned Spaces
// browser. The service must authorize the account, hold exclusive capture access
// and persist the private journal before exposing this through any public route.
// This does not initialize/unlock a vault, approve consent or verify identity.
func (b *Browser) NewSiteLogin(account, revision, loginURL, actor string, journal func(keyvault.LoginAttempt) error) (*keyvault.Login, error) {
	if b == nil || b.Client == nil || b.Client.space == "" || b.Client.loginProvider.Binary == "" {
		return nil, errors.New("site login requires an owned Spaces browser")
	}
	c := b.Client
	p := keyvault.LoginPlan{Provider: c.loginProvider, Account: account, Revision: revision, URL: loginURL, Actor: actor, Space: c.space, Session: b.Session, TargetID: b.TargetID, TabID: b.TabID}
	return keyvault.NewLogin(p, journal, func(ctx context.Context) keyvault.Report { return keyvault.Check(ctx, p.Provider) }, func(ctx context.Context, plan keyvault.LoginPlan, requestID string) ([]byte, error) {
		if plan != p || b.Client != c || c.space != p.Space || c.loginProvider != p.Provider || b.Session != p.Session || b.TargetID != p.TargetID || b.TabID != p.TabID {
			return nil, keyvault.LoginBindingMismatch
		}
		args := map[string]any{"space": p.Space, "url": p.URL, "agent": p.Actor, "session": p.Session, "target_id": p.TargetID, "tab_id": p.TabID, "relay_plaintext_ack": false, "wait_secs": 20}
		if requestID != "" {
			args["request_id"] = requestID
		}
		// RPC has a process-scoped transport. A deadline kills only this owned
		// MCP client; the caller must close/fence capture after uncertainty.
		ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		stop := context.AfterFunc(ctx, func() {
			if c.cmd != nil && c.cmd.Process != nil {
				_ = c.cmd.Process.Kill()
			}
		})
		raw, err := c.RPC("tools/call", map[string]any{"name": "request_site_login", "arguments": args})
		stopped := stop()
		if err != nil || !stopped || ctx.Err() != nil {
			return nil, keyvault.LoginTransportUnavailable
		}
		return siteLoginResult(raw)
	})
}

// Decode only this tool's bounded envelope. Free-form provider errors, hints,
// images and unknown fields never become a failure reason. A tool refusal says
// nothing about whether a previous fill occurred, so the coordinator still fences.
func siteLoginResult(raw []byte) ([]byte, error) {
	if len(raw) > 32768 {
		return nil, keyvault.LoginResponseInvalid
	}
	if _, err := jsonvalue.Decode(raw); err != nil {
		return nil, keyvault.LoginResponseInvalid
	}
	var envelope struct {
		IsError    bool            `json:"isError"`
		Structured json.RawMessage `json:"structuredContent"`
		Content    []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	}
	if json.Unmarshal(raw, &envelope) != nil {
		return nil, keyvault.LoginResponseInvalid
	}
	if envelope.IsError {
		return nil, keyvault.LoginProviderRefused
	}
	var result map[string]any
	if len(envelope.Structured) > 0 && string(envelope.Structured) != "null" {
		value, err := jsonvalue.Decode(envelope.Structured)
		if err != nil {
			return nil, keyvault.LoginResponseInvalid
		}
		result, _ = value.(map[string]any)
	} else {
		for _, content := range envelope.Content {
			if content.Type != "text" {
				continue
			}
			// The first text block is the tool result, not a search for a later
			// favorable response after malformed or ambiguous data.
			value, err := jsonvalue.Decode([]byte(content.Text))
			if err != nil {
				return nil, keyvault.LoginResponseInvalid
			}
			result, _ = value.(map[string]any)
			break
		}
	}
	if result == nil {
		return nil, keyvault.LoginResponseInvalid
	}
	if result["effect"] == "refused" {
		return nil, keyvault.LoginProviderRefused
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		return nil, keyvault.LoginResponseInvalid
	}
	return encoded, nil
}
