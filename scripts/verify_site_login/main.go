// Actual empty-provider refusal. No vault initialization or consent request.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/cua"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/keyvault"
)

func main() {
	must := func(err error) {
		if err != nil {
			panic(err)
		}
	}
	var cfg cua.SpacesBrowserConfig
	raw, err := os.ReadFile(os.Args[1])
	must(err)
	must(json.Unmarshal(raw, &cfg))
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	checks := map[string]bool{}
	status := keyvault.Check(ctx, keyvault.Config{Binary: cfg.CLI, Home: cfg.Home})
	if status.Reason != "vault_uninitialized" || status.RequestsReady {
		panic("requires verified empty provider")
	}
	checks["real_provider_uninitialized"] = true
	var owned cua.SpacesBrowserOwnership
	b, err := cua.PrepareSpacesTracked(ctx, cfg, "login-refusal", "", nil, func(cp cua.SpacesBrowserOwnership) error { owned = cp; return nil })
	must(err)
	defer b.Close()
	journalCalls := 0
	login, err := b.NewSiteLogin("test-account", "test-revision", "https://example.test/login", "test-owner", func(keyvault.LoginAttempt) error { journalCalls++; return nil })
	must(err)
	v, err := login.Begin(ctx)
	if err == nil || v.Phase != "new" || v.IdentityVerified || journalCalls != 0 {
		panic("empty provider did not refuse before request journal")
	}
	checks["owned_browser_login_refused_before_dispatch"] = true
	if _, err = login.ContinueAfterUserApproval(ctx); err == nil {
		panic("continuation without pending request")
	}
	checks["no_pending_continuation"] = true
	_, err = b.Call("get_browser_state", map[string]any{"snapshot_format": "semantic_v2"})
	must(err)
	checks["browser_control_usable_after_refusal"] = true
	must(b.Close())
	_, err = cua.VerifySpacesBrowserCleanup(ctx, &owned)
	must(err)
	checks["owned_browser_runtime_cleanup"] = true
	data, err := json.MarshalIndent(map[string]any{"status": "passed", "scope": "Real signed empty-provider refusal on an owned local Spaces browser. No setup, approval or password delivery; positive consent and fill remain unverified.", "checks": checks}, "", "  ")
	must(err)
	must(os.WriteFile(os.Args[2], append(data, '\n'), 0600))
	fmt.Println("5 real empty-provider/browser checks passed")
}
