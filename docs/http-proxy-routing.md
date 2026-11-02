# Selected Go HTTP routing

Browser environments can now persist an optional `http_proxy` for Go broker reads and their independent bearer/cookie identity verification. Omit it for direct Go connections. This configures the host broker, not the saved executable's network environment.

```json
{
  "id": "routed-service",
  "kind": "browser",
  "origins": ["https://api.example.com"],
  "http_proxy": {"kind": "socks5", "address": "127.0.0.1:1080"},
  "http_rules": [{
    "id": "service.read",
    "url": "https://api.example.com/read",
    "method": "GET",
    "network": "public",
    "read_only": true,
    "auth": false,
    "max_calls": 1,
    "max_response_bytes": 65536
  }]
}
```

Submit through owner-only `environment.put`. The example is a configuration shape, not a verified provider contract. Environments remain immutable; route changes require a new environment/account configuration and validation. Per-rule proxy overrides, unknown proxy fields, username/password fields, URLs, DNS proxy names, zero ports, unspecified/multicast addresses and bypass lists are refused. The proxy address must be a canonical literal IPv4 or IPv6 address and port. Consequential operations and Android environments do not accept this routing contract.

**Cua browser routing is unchanged.** The released Driver 0.37.0 `browser_prepare` schema was inspected again and contains no proxy field (`outputs/browser-routing-contract.json`). HTTP routing must not be advertised as browser-wide routing, profile anonymity, a VPN or a network sandbox for browser background traffic. Native/device routing, browser routing and VPN selection remain incomplete parts of the project brief.

## Transport and authority

The broker uses pinned `golang.org/x/net/proxy` v0.61.0 and its context-aware SOCKS5 dialer, with a direct `net.Dialer` for the selected proxy connection. This raises the service module's minimum Go version to 1.26; the validated bundled compiler remains 1.27.3. The module and checksums are recorded in go.mod/go.sum. See the [Go proxy package](https://pkg.go.dev/golang.org/x/net/proxy) for the reused transport API.

The fixed operation URL, method, origin, query and response budgets still apply. The host resolves the destination locally, rejects the entire answer if any address violates its public/loopback policy, and sends an approved IP to SOCKS5. The proxy never receives a destination hostname to resolve independently. Public reads still require HTTPS, normal certificate/hostname verification and redirect refusal. SOCKS negotiation, TLS and request deadlines remain bounded and cancellation closes stalled negotiation. There is no automatic direct fallback. `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` and `NO_PROXY` do not override the explicit route.

The proxy is a trusted routing component selected by the owner. It is not independently authenticated by this no-auth SOCKS5 contract. Destination TLS protects public request contents, but the proxy observes destination addresses and traffic metadata. Controlled loopback HTTP remains plaintext and is only a fixture/local policy. A proxy can refuse or misroute traffic; the product cannot attest the proxy's remote egress or server implementation. Local destination-policy checks do not prove what an untrusted proxy actually connects to.

Provider credentials stay in the host broker. Bearer import, validation and job execution use the environment's route for identity verification. Controlled cookie handoff, revalidation and recovery use the same transport policy; cookie identity no longer relies on the ambient default HTTP transport. Saved Go still receives only the local per-run broker URL/token and cannot select another route. Hybrid policy hashes include an explicitly configured HTTP route, preserving previous hashes when no route is configured. The hybrid HTTP portion shares this adapter; a dedicated live hybrid/proxy scenario remains unverified.

## Audit interpretation

Successful connection observations include:

- `route`: `direct` or `socks5`.
- `remote_address`: the actual TCP peer seen by the host. With SOCKS5 this is the proxy.
- `proxy_address`: the configured SOCKS endpoint, when selected.
- `requested_destination`: the validated IP/port requested inside the SOCKS tunnel; this is not a measured remote-peer address behind the proxy.
- Existing TLS version, server name, verified-chain and connection-reuse metadata.

A handshake failure may have no successful connection observation. These are transport facts, not proof of provider identity beyond TLS or proof of business outcomes.

## Verification

```sh
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -race -o work/workflow-proxy ./cmd/workflow
work/venv/bin/python scripts/verify_public_https.py \
  --binary "$PWD/work/workflow-proxy" --socks-proxy \
  --output outputs/proxy-public-https-checks.json
work/venv/bin/python scripts/verify_credentials.py \
  --binary "$PWD/work/workflow-proxy" --socks-proxy \
  --output outputs/proxy-bearer-checks.json
# With the documented catalog fixture running on port 7320:
work/venv/bin/python scripts/verify_proxy_cookie.py --binary "$PWD/work/workflow-proxy"
```

The verifiers use a separate loopback SOCKS fixture that forwards actual sockets, records only IP/port/address type and rejects destination hostnames. It admits only the explicit local catalog endpoint or public TCP/443, as selected by the verifier; it is not part of the production service.

The public check compares three fresh Cua observations against actual Frankfurter HTTPS responses through the selected proxy, verifies destination TLS and proxy-peer attribution, restarts the service, executes through delegated MCP/CLI, and compares a further fresh visible outcome. Closing the proxy must fail a valid saved request without direct fallback. Cua observations use their existing browser route; this verifier does not attest host VPN or OS proxy configuration.

The bearer check exercises two isolated accounts, fixed identity checks, fresh validation, replacement and Cua-console same-job recovery, then delegated execution after restart. The cookie check exercises browser-cookie handoff, expiry, wrong-account refusal and same-job recovery through the selected Go route. Closing that proxy must pause the next authenticated run instead of verifying identity directly. The cookie verifier now waits for the visible signed-in fixture identity before requesting a handoff; its first routed attempt exposed the previous asynchronous click/handoff race.

Focused tests cover selected-IP tunneling, provider TLS refusal, ambient-variable independence, public/private address policy before proxy connection, stalled negotiation cancellation, route failure with no destination request, bearer/cookie identity routing, immutable environment persistence, delegated route-change refusal and invalid configuration. Required full race and vet checks cover the dependency update as well. External proxy authentication, remote proxy deployments, browser/VPN/device routes and production-provider authentication remain unverified or unsupported.
