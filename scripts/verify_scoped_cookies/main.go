// Real local Spaces browser -> private CDP cookies -> sandboxed Go broker.
// The fixture issues test cookies; no saved-password provider is invoked.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/broker"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/collector"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/cua"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

func main() {
	must := func(err error) {
		if err != nil {
			panic(err)
		}
	}
	assert := func(ok bool, message string) {
		if !ok {
			panic(message)
		}
	}
	var cfg cua.SpacesBrowserConfig
	raw, err := os.ReadFile(os.Args[1])
	must(err)
	must(json.Unmarshal(raw, &cfg))
	checks := map[string]bool{}
	report := map[string]any{"status": "running", "checks": checks, "scope": "Real local Spaces browser, CDP metadata and macOS sandboxed agent-authored Go against a controlled HTTP fixture. Internal adapter only; public handoff, public HTTPS provider and approved password delivery are not validated."}
	defer func() {
		recovered := recover()
		if recovered != nil {
			report["status"] = "failed"
		}
		data, e := json.MarshalIndent(report, "", "  ")
		must(e)
		must(os.WriteFile(os.Args[2], append(data, '\n'), 0600))
		if recovered != nil {
			panic(recovered)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	rootSecret, apiSecret := evidence.ID(), evidence.ID()
	var directHits atomic.Int32
	stocks := map[string]int{"blue": 17, "green": 29, "red": 43}
	fixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		switch r.URL.Path {
		case "/login":
			for path, value := range map[string]string{"/": rootSecret, "/api": apiSecret} {
				http.SetCookie(w, &http.Cookie{Name: "sid", Value: value, Path: path, HttpOnly: true, Expires: time.Now().Add(10 * time.Minute)})
			}
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<title>Scoped cookies fixture</title><p>Local test session ready</p>`)
		case "/ui":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprintf(w, `<title>Scoped cookies fixture</title><p>Query: %s</p><p>Stock: %d</p>`, q, stocks[q])
		case "/api/me", "/api/catalog":
			if r.Header.Get("Cookie") != "sid="+apiSecret+"; sid="+rootSecret {
				http.Error(w, "wrong cookie scope", 401)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Path == "/api/me" {
				fmt.Fprint(w, `{"user":{"subject":"fixture-alice"}}`)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"query": q, "stock": stocks[q]})
		case "/outside":
			if r.Header.Get("Cookie") != "sid="+rootSecret {
				http.Error(w, "wrong cookie scope", 401)
				return
			}
			fmt.Fprint(w, `{"outside":true}`)
		case "/forbidden":
			directHits.Add(1)
			http.Error(w, "direct forbidden", 403)
		default:
			http.NotFound(w, r)
		}
	}))
	defer fixture.Close()
	var owned cua.SpacesBrowserOwnership
	b, err := cua.PrepareSpacesTracked(ctx, cfg, "scoped-cookies", "", nil, func(cp cua.SpacesBrowserOwnership) error {
		owned = cp
		data, e := json.Marshal(cp)
		if e != nil {
			return e
		}
		return os.WriteFile(filepath.Join(cfg.Root, "ownership.json"), data, 0600)
	})
	must(err)
	defer b.Close()
	store, err := evidence.New(filepath.Join(cfg.Root, "evidence"))
	must(err)
	observer := &collector.CDP{Endpoint: b.CDPEndpoint, Scope: collector.Scope{RunID: "cookies", AccountID: "a", EnvironmentID: "browser", ProcessID: b.PID}, Store: store, Modules: []string{"cdp-network"}, Origins: []string{fixture.URL}}
	must(observer.Start(ctx))
	defer observer.Stop()
	_, err = b.Call("browser_navigate", map[string]any{"url": fixture.URL + "/login"})
	must(err)
	raw, err = observer.CookiesForURLs(ctx, []string{fixture.URL + "/api/me", fixture.URL + "/api/catalog", fixture.URL + "/outside"})
	must(err)
	var received struct {
		Cookies []struct {
			Name, Value, Domain, Path string
			Secure                    bool
			Expires                   float64
			PartitionKey              json.RawMessage
		}
	}
	must(json.Unmarshal(raw, &received))
	cookies := []broker.Cookie{}
	for _, cookie := range received.Cookies {
		assert(len(cookie.PartitionKey) == 0, "partitioned cookie unsupported")
		expires := time.Time{}
		if cookie.Expires > 0 {
			expires = time.UnixMilli(int64(cookie.Expires * 1000))
		}
		cookies = append(cookies, broker.Cookie{Name: cookie.Name, Value: cookie.Value, Domain: cookie.Domain, Path: cookie.Path, Secure: cookie.Secure, Expires: expires})
	}
	assert(len(cookies) == 2, "two actual path-scoped browser cookies required")
	must(broker.ValidateCookies(fixture.URL, cookies))
	for _, c := range cookies {
		assert(c.Expires.After(time.Now()), "browser expiry metadata missing")
	}
	checks["real_browser_cookie_metadata"] = true
	_, err = observer.CookiesForURLs(ctx, []string{fixture.URL + "/api/me", "http://127.0.0.1:1/foreign"})
	assert(err != nil, "mixed cookie query origins admitted")
	checks["mixed_origin_cookie_query_refused"] = true
	rule := func(id, path string) broker.Rule {
		return broker.Rule{ID: id, URL: fixture.URL + path, Method: "GET", Network: "loopback", ReadOnly: true, Auth: true, MaxCalls: 1, MaxResponseBytes: 4096}
	}
	identityRule := rule("identity.read", "/api/me")
	expiry := time.Now().Add(3 * time.Minute)
	identity, err := broker.VerifyScopedCookie(ctx, identityRule, fixture.URL, cookies, expiry, []string{"user", "subject"})
	must(err)
	assert(identity == "fixture-alice", "wrong independently verified identity")
	checks["nested_identity_verified_with_path_cookies"] = true
	session, err := json.Marshal(map[string]any{"origin": fixture.URL, "expires": expiry, "cookies": cookies})
	must(err)
	source, err := os.ReadFile("examples/scopedcookies/workflow.go")
	must(err)
	contract, err := store.Append(evidence.Event{RunID: "cookies", AccountID: "a", EnvironmentID: "browser", Kind: "test.contract", Data: map[string]any{"provenance": "declared controlled fixture contract; not inferred production semantics", "origin": fixture.URL, "paths": []string{"/api/me", "/api/catalog", "/outside"}}}, nil)
	must(err)
	manager := workflow.Manager{Root: filepath.Join(cfg.Root, "workflows"), Go: os.Args[3]}
	v, err := manager.Create(workflow.Spec{Name: "scoped-cookies", AccountID: "a", Mode: "http", Transport: "broker", Operations: []string{"catalog.read", "outside.read"}, RequiresAuth: true, ReadOnly: true, TimeoutSeconds: 8, Evidence: []string{"cookies/" + contract.ID}, AllowedOrigins: []string{fixture.URL}, Source: string(source)})
	must(err)
	v, err = manager.Build(ctx, v.ID)
	must(err)
	rules := []broker.Rule{rule("catalog.read", "/api/catalog"), rule("outside.read", "/outside")}
	for i := range rules {
		rules[i].Query = map[string]broker.Parameter{"q": {Required: true, MaxBytes: 8}}
	}
	cases := []workflow.Validation{}
	results := []workflow.Result{}
	for _, q := range []string{"blue", "green", "red"} {
		_, err = b.Call("browser_navigate", map[string]any{"url": fixture.URL + "/ui?q=" + url.QueryEscape(q)})
		must(err)
		snapshot, e := b.Call("get_browser_state", map[string]any{"snapshot_format": "semantic_v2"})
		must(e)
		text, e := json.Marshal(snapshot)
		must(e)
		assert(strings.Contains(string(text), fmt.Sprintf("Stock: %d", stocks[q])) && strings.Contains(string(text), "Query: "+q), "fresh Cua UI outcome absent")
		observation, e := store.Append(evidence.Event{RunID: "cookies", AccountID: "a", EnvironmentID: "browser", Kind: "browser.ui", ProcessID: b.PID, Data: map[string]any{"provenance": "observed actual Cua semantic snapshot", "query": q}}, text)
		must(e)
		input, _ := json.Marshal(map[string]string{"query": q, "probe": fixture.URL + "/forbidden"})
		expected, _ := json.Marshal(map[string]any{"query": q, "stock": stocks[q], "outside": true})
		result, e := manager.RunAuthorized(ctx, v.ID, input, true, string(session), rules)
		must(e)
		var actual map[string]any
		must(json.Unmarshal(result.Output, &actual))
		assert(actual["query"] == q && actual["stock"] == float64(stocks[q]) && actual["outside"] == true, "Go/UI mismatch")
		assert(result.Broker != nil && result.Broker.Calls["catalog.read"] == 1 && result.Broker.Calls["outside.read"] == 1, "broker audit absent")
		results = append(results, result)
		cases = append(cases, workflow.Validation{Input: input, Expected: expected, OutcomeEvidence: "cookies/" + observation.ID})
		checks["fresh_cua_go_"+q] = true
	}
	v, err = manager.ValidateAuthorized(ctx, v.ID, cases[:2], string(session), rules)
	must(err)
	assert(v.Validated, "saved validation failed")
	_, err = manager.RunAuthorized(ctx, v.ID, cases[2].Input, false, string(session), rules)
	must(err)
	checks["saved_validation_and_heldout_execution"] = true
	assert(directHits.Load() == 0, "workflow reached direct fixture endpoint")
	checks["broker_only_sandbox_and_no_session_env"] = true
	_, err = observer.Stop()
	must(err)
	must(b.Close())
	_, err = cua.VerifySpacesBrowserCleanup(ctx, &owned)
	must(err)
	checks["owned_browser_runtime_cleanup"] = true
	report["results"] = results
	report["validation"] = v.Validation
	report["status"] = "passed"
	data, err := json.Marshal(report)
	must(err)
	assert(!strings.Contains(string(data), rootSecret) && !strings.Contains(string(data), apiSecret), "report exposed credential")
	checks["report_has_no_cookie_values"] = true
	fmt.Printf("%d real scoped-cookie checks passed\n", len(checks))
}
