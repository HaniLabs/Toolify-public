# Public HTTPS workflow verification

The program now has a measured public-network read path through Frankfurter's historical currency API. Real Cua observations supplied discovery evidence; an agent authored `examples/publicrates/workflow.go`; three changed inputs from a fresh browser capture matched its compiled Go results. A fourth input ran through delegated MCP after service restart, was retrieved through CLI, and matched a subsequent Cua observation. This is one public unauthenticated provider, not proof of arbitrary-site compatibility or production authentication.

The [provider documentation](https://frankfurter.dev/) describes the public API, `base`, `quotes` and `date` parameters, and error responses. The example uses a fixed historical date per input to avoid comparing a moving latest value. It requests one distinct uppercase currency pair and requires the returned date to equal the requested date. A missing-date fallback, schema change, nonpositive rate or provider error fails execution; the example does not silently substitute another date. These are reference-data retrieval checks, not a live trading or accounting application.

## Authority and transport evidence

The immutable environment binds `rates.history` to `GET https://api.frankfurter.dev/v2/rates`, `network: public`, three bounded query fields, one call per execution and a 16 KiB response limit. The compiled process can reach only its ephemeral loopback broker. It receives no provider credentials and cannot select another destination, method or header. Redirects and ambient proxies remain disabled. Every resolved address must satisfy the public-address policy before the broker dials a numeric address with the original TLS hostname.

Read-operation audits now include the declared network policy and observed selected remote address, connection reuse flag, TLS version, server name and certificate-verification result. The host records these through Go [HTTP trace callbacks](https://pkg.go.dev/net/http/httptrace) and [TLS connection state](https://pkg.go.dev/crypto/tls#ConnectionState). Query values, request headers and certificate contents are excluded. HTTP and failed/untrusted TLS handshakes never acquire a positive TLS-verification flag. Missing fields mean unavailable observation, not successful verification. These fields currently cover broker reads; controlled write/receipt audits retain their separate existing contract.

TLS hostname and certificate verification must succeed for the configured endpoint. Address resolution is a point-in-time observation, not a pin; future runs resolve and check addresses again. A verified transport does not establish business-data correctness or browser-to-HTTP authentication transfer.

## Outcome admission

All HTTP workflow validation now requires explicit `evidence.artifact` permission and a completed fresh browser capture with persisted account, environment and target binding and no unresolved cleanup. Expected JSON must match exactly one protected visible main-frame text node. Matching strings in searchable metadata, hidden/child-frame content, duplicate matches, foreign targets/origins and active/interrupted captures are refused. An interactive policy, when configured, additionally constrains the exact page; owner-declared text projections retain their existing semantics. Capture records missing target binding cannot support a new promotion; record fresh observations instead.

This closes the former metadata-only JSON comparison path. It applies to read validation and to admission of owner-approved controlled write validation. Interactive/hybrid validation still reserves a live capture for independent before/after observation; it does not switch to completed captures.

## Reproduction

```sh
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/workflow-public-https ./cmd/workflow
work/venv/bin/python scripts/verify_public_https.py
```

The verifier starts an isolated local service, makes a bounded set of live public requests and writes `outputs/public-https-verification.json`. It preserves its evidence, compiled version and private principal token under the reported `work/` state directory. No secret is printed. Repeated runs depend on provider availability and may encounter rate limits or data/schema changes; the verifier does not replace failures with fixture responses or loosen TLS checks.

Tests cover verified/untrusted/plaintext connection reports and protected outcome binding/refusals. The real check also verifies altered expectations, a missing artifact grant, active-capture refusal, service restart, delegated MCP/CLI access and invalid input with zero upstream requests. The existing authenticated catalog and controlled reservation regressions separately check that local recovery and explicit write approval remain intact.

Production credentials, general sign-in handoff, public-network writes, selected proxies/VPNs and Windows/Linux execution remain separate unfinished work.
