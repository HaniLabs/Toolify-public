# Persisted page and HTTP language preferences

Immutable environments can declare `browser_settings.languages`. Each HTTP rule can separately declare `languages`. Both accept the same ordered, bounded language list. Set both when a saved HTTP workflow should request the same language observed through Cua; neither silently inherits the other.

```json
{
  "id": "french-catalog",
  "kind": "browser",
  "origins": ["http://127.0.0.1:7320"],
  "browser_settings": {"languages": ["fr-FR", "fr", "en"], "locale": "en-US"},
  "http_rules": [{
    "id": "catalog.lookup", "url": "http://127.0.0.1:7320/api/catalog",
    "method": "GET", "network": "loopback", "read_only": true, "auth": false,
    "languages": ["fr-FR", "fr", "en"],
    "query": {"q": {"required": true, "max_bytes": 100}},
    "max_calls": 1, "max_response_bytes": 4096
  }]
}
```

`locale` still controls Intl number/date formatting. `languages` controls the owned page's language preference and generated Accept-Language header. The example intentionally keeps English Intl formatting alongside French page/network preferences. Neither setting changes OS language, browser chrome language, translation settings or the content a server chooses to return.

## Scope and implementation

The fixed page configuration adapter invokes `Emulation.setUserAgentOverride` with an empty `userAgent`, the configured comma-separated `acceptLanguage`, and no platform or user-agent metadata override. Chromium's [override implementation](https://chromium.googlesource.com/chromium/src.git/+/HEAD/content/browser/devtools/protocol/emulation_handler.cc) handles language separately from a nonempty user-agent override. The program exposes only the language list, never arbitrary CDP parameters or scripts. Cua remains the interaction owner.

This is a runtime-dependent page override. The existing settings connection stays alive throughout capture; loss interrupts the capture. Configuration is persisted by the program and reapplied on named-profile reopen and service restart. It is not a claim that Chrome permanently saves emulated preferences in its profile.

For broker rules, the host generates a header with descending weights: `fr-FR,fr;q=0.9,en;q=0.8`. It applies that header to the declared read operation, or to the controlled approved POST and its receipt lookup. The compiled workflow cannot pass request headers or choose a different language. Browser capture, broker rules and authentication identity probes remain separate scopes: this does not change the independent identity probe or legacy direct-workflow client. Hybrid broker requests reuse the rule configuration, but the dedicated live check covers HTTP-mode workflows.

Omitted language lists preserve the previous behavior. They do not cause Go HTTP clients to copy the browser's default language. Android rejects browser settings, as before.

## Validation and evidence

Lists contain 1–6 tags, with no case-insensitive duplicates. The admitted subset is a two/three-letter primary language, optional script and region, and bounded variants. Tags are at most 63 bytes. Repeated subtags, wildcard/header syntax, caller weights, private-use-only tags and extension sequences are refused. This is a syntax check, not a language registry or canonicalizer; configured spelling is retained.

The real controlled verifier compares an unconfigured baseline with French and Japanese preferences. Cua independently observes `navigator.language`, `navigator.languages`, Intl locale, actual navigation headers and fetch results. The observed user agent, platform, user-agent data and client-hint headers remain equal to the baseline. A named French profile reopens with the same configuration after service restart.

The agent-authored `examples/languagecatalog/workflow.go` consumes the observed endpoint through the broker. Each language account has two fresh validation inputs and one held-out input. After another service restart, both saved Go workflows reproduce the held-out Cua result with one broker request each. The header comes from immutable owner configuration, not a generated program or guessed locale.

```sh
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/workflow-languages ./cmd/workflow
work/venv/bin/python scripts/verify_language_preferences.py
```

The report is `outputs/language-preferences-verification.json`. Unit tests cover invalid lists, exact fixed CDP arguments, request-header override refusal, immutable persistence, and language propagation to controlled writes and receipt reads. The authenticated catalog regression checks the unchanged default path and sign-in recovery.

Measured behavior is the owned Chromium page on macOS and configured Go broker requests. Worker/popup language, other tabs, other browser versions/platforms, OS/browser chrome changes, proxy/VPN routing and arbitrary server content negotiation remain unverified or unimplemented. Reapplying language does not establish valid authentication or hide automation.
