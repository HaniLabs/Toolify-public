# Read-only HTTP authority broker

A saved Go workflow can use `transport: "broker"` and declare logical `operations` instead of receiving direct access to a server port. The owner creates immutable `http_rules` in the account's environment. Each rule fixes a URL including its path, GET/HEAD method, read-only semantic attestation, authentication requirement, allowed query keys and limits. GET alone is not proof that a remote operation is read-only; the owner must establish that property before declaring a rule.

Example environment fields for the controlled authenticated catalog:

```json
{
  "id": "catalog-env",
  "kind": "browser",
  "origins": ["http://127.0.0.1:7320"],
  "http_rules": [{
    "id": "catalog.lookup",
    "url": "http://127.0.0.1:7320/private/catalog",
    "method": "GET",
    "network": "loopback",
    "read_only": true,
    "auth": true,
    "query": {"q": {"required": true, "max_bytes": 200}},
    "max_calls": 1,
    "max_response_bytes": 65536
  }]
}
```

Rules must belong to an environment origin. Public routes require HTTPS and a public resolved address; local routes require literal IPv4 loopback. URLs cannot contain credentials, queries or fragments. Redirects, ambient proxies, arbitrary request headers/bodies and cookie jars are disabled. The dialer validates every resolved address, then dials a selected numeric address, retaining the original TLS hostname check. Private, loopback, link-local and listed special-use ranges are refused for public rules. The conservative exclusions were checked against the [IANA IPv4](https://www.iana.org/assignments/iana-ipv4-special-registry) and [IPv6](https://www.iana.org/assignments/iana-ipv6-special-registry) registries on 2026-10-22; IPv6 is additionally restricted to 2000::/3. New address allocations require a policy update. Controlled local/DNS-denial tests remain in place. Real public HTTPS discovery, fresh Cua outcome validation, delegated MCP execution and TLS connection audits are now measured for Frankfurter historical rates; see [public-https.md](public-https.md). Other providers and public authenticated handoff remain unverified.

An account's `http_operations` maps each delegated principal to explicit operation IDs, separately from API `grants`. For example, `{"agent": ["catalog.lookup"]}` accompanies that agent's `workflow.validate`/`workflow.run` permissions. Omission grants no broker operations. The owner may use any declared rule. `account.access` replaces both grant maps; revocation drains existing runs and disables schedules. Jobs retain the initiating principal through recovery. Schedules recheck the creator's authority. Environments containing HTTP rules refuse direct workflows, preventing a direct-port bypass.

The workflow declares:

```json
{"transport":"broker","operations":["catalog.lookup"]}
```

The ordinary Go program receives `WORKFLOW_BROKER_URL` and a short-lived `WORKFLOW_BROKER_TOKEN`. It posts JSON to `/v1/request` using `Authorization: Bearer TOKEN`:

```json
{"operation":"catalog.lookup","query":{"q":"blue"}}
```

A successful broker response contains `status`, `content_type`, and `body_base64`. HTTP errors from the permitted upstream remain visible through `status`; transport, redirect and policy failures return a broker error. An authenticated upstream 401 moves the product job into `needs-sign-in`, including when the workflow process itself does not detect the status. See `examples/brokercatalog/workflow.go` for the agent-authored catalog example.

The workflow process receives no `WORKFLOW_SESSION_JSON` in broker mode. The service obtains and independently verifies the account handoff, and the broker adds its cookie only to rules marked `auth` at the same credential origin. Response headers such as Set-Cookie are not forwarded. Exact known cookie values are scrubbed from bodies/content type and returned process output; this is not universal detection of encoded secrets or malicious upstream disclosure. The selected upstream and owner configuration remain trust boundaries. Production credential acquisition and generic identity providers remain unavailable.

For each execution, macOS Seatbelt allows only the ephemeral broker's loopback port, plus the existing restricted loader/runtime files. The broker listens on 127.0.0.1. Seatbelt's supported address syntax is `localhost:PORT`, so the OS rule covers loopback at that port; its capability check is separate. The sandbox does not provide general CPU/memory isolation or containment against a compromised trusted host/kernel. Windows/Linux runners are unavailable.

Limits are 32 operations, 32 total upstream calls per execution, each rule's smaller call budget, four concurrent upstream requests, 16 query keys, 4 KiB per query value and at most 1 MiB per response. The enclosing workflow deadline also applies. Broker close cancels and joins admitted handlers before completing execution/revocation. Saved validation cases and job results include bounded audit metadata (operation, fixed URL/method, status, bytes and denials); query values, bodies, cookies and capability tokens are excluded. Failed/canceled jobs retain collected broker audit data.

Legacy `direct` or omitted transport remains available only in environments without HTTP rules and only for controlled 127.0.0.1 fixtures. That path still passes session material into authenticated binaries and cannot enforce HTTP methods/paths. It is not a production authority policy. A separate [controlled write contract](transactions.md) supports one authenticated loopback POST with owner approval and independent receipt reconciliation. Public-network writes and general production transaction support remain unavailable.

Reproduce controlled authenticated Cua discovery, three fresh outcome comparisons, broker execution, expiry, wrong-identity refusal and same-job recovery:

```sh
work/venv/bin/python scripts/verify_fixture.py --broker --auth --output outputs/broker-auth-checks.json
```

The Go suite additionally runs the actual macOS sandbox to verify direct origin access is denied while the broker succeeds, credentials are absent from the workflow environment, and authenticated 401 retains audit data and requires sign-in. Broker tests cover method/parameter authority, budgets/concurrency, redirect refusal, response size limits, credential stripping, cancellation and private-address rejection. These checks establish the tested cases, not general production readiness.

Read-operation audit events retain declared network policy and observed connection/TLS metadata without query values or headers. TLS verification is a transport fact, separate from outcome validation. HTTP workflow promotion now reads protected visible JSON/text from a completed account/target-bound browser capture and requires explicit artifact permission; it no longer searches redacted metadata for matching JSON.

Optional rule `languages` supplies 1–6 ordered language preferences through a host-generated Accept-Language header. It applies to reads and controlled writes/receipt lookups; workflow callers cannot override headers. Browser language is configured separately through `browser_settings.languages`; see [language preferences](language-preferences.md).


## Linux transport

On Linux, saved Go reaches the operation broker through the private Unix socket
reported in `WORKFLOW_BROKER_SOCKET`; its mode-specific logical URL and token
remain required. The updated catalog example supplies the conditional transport.
Direct TCP/UDP is denied, including direct calls to declared upstream origins.
Existing TCP-only sources require an authored change and fresh validation.
See [linux-execution-sandbox.md](linux-execution-sandbox.md) for prerequisites,
measured scope, resource limits and remaining Linux-host discovery gaps.
