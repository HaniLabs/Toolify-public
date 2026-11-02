# Decoded HTTP collector integration

The internal `collector.HTTPProxy` adapter runs pinned mitmproxy 12.3.0 in a separate Python environment and implements the program's Collector interface. It observes actual HTTP requests and responses through a coordinator-owned loopback listener. Cua retains all interaction and Android lifecycle control. Owned Android emulator environments can now select it through `android_http_capture`; capture API/MCP/CLI and saved interactive workflow execution share its durable ownership, cancellation, recovery and coverage lifecycle. The public integration has separate validation below; the older internal checks alone do not establish this behavior.

The earlier Backchannel reuse assessment found a useful mitmproxy response-hook pattern, but its own service and redaction/lifecycle assumptions do not supply this program's encrypted evidence and ownership contracts. This adapter uses mitmproxy's [addon hooks](https://docs.mitmproxy.org/stable/api/events.html) directly. Its [HTTP flow model](https://docs.mitmproxy.org/stable/api/mitmproxy/http.html) supplies request/response pairs and timestamps. Dependencies are pinned in `integrations/network/requirements.lock`; mitmproxy's MIT license is recorded by its [published package](https://pypi.org/project/mitmproxy/12.3.0/).

## Configuration and scope

The selected origins are canonical literal IPv4 `http://IP:PORT` origins, at most sixteen. The listener binds only `127.0.0.1` on an explicitly selected or ephemeral port. The helper refuses requests outside that list, CONNECT, upgrades and unsupported protocols. It never installs a trust certificate or modifies system proxy settings. Mitmproxy uses a private temporary configuration directory; its generated private CA material is unused and removed on normal shutdown. Hard termination can leave private temporary setup files.

An explicit `emulator_host_alias` option maps the emulator's `10.0.2.2` destination to host `127.0.0.1`, preserving the requested URL and the actual server address/peer separately in protected evidence. This is a declared remap, not a claim that the proxy connected to the literal device-side address. DNS-based origins, HTTPS interception, TLS tunneling, authenticated upstream proxies, process-capture modes and arbitrary device networking are unavailable in this adapter.

Origin admission controls forwarding destinations; it is not app authorization or a policy for consequential actions. Other local clients can access the listener. A proxy flow therefore does not establish which app, device, PID or helper produced the request. Flow UUIDs associate the observed request and response only. Source host-wall timestamps and host receipt time are retained; clock drift/jumps and buffering uncertainty remain unmeasured. Optional action-window links are explicitly inferred. Public Android captures add action-window links where timing overlaps; these remain inferred and do not identify the source app. The older internal verifier leaves them absent.

## Evidence and bounds

The helper sends originals over a private inherited pipe. The Go adapter encrypts the complete admitted flow record with the existing account-scoped evidence store. It retains the requested URL, request/response headers and body bytes, connection identifiers, original timestamps, actual server peer and status. Base64 preserves captured body and parsed header-field bytes; content encodings such as gzip are not automatically decoded by this adapter. Ordinary metadata contains the selected origin, method/status, failure flag, length/hash and attribution limits. Query values, path text, header values and bodies are omitted from ordinary metadata.

Each body is retained only up to 64 KiB and each message's headers up to 32 KiB. Larger streamed bodies are forwarded without a captured body and counted as omissions. Mitmproxy's 1 MiB body limit can reject larger traffic. There are at most sixteen admitted client connections and concurrent flows; the helper queue has 128 entries. Admitted evidence is bounded to 5,000 flows and 8 MiB per capture, with independent Go-side limits. These are capture/protocol bounds, not a proof of a hard process-memory ceiling. Busy or rejected traffic changes application behavior; this collector must not be described as transparent.

The helper starts forwarding only after the Go ownership callback succeeds and configuration is delivered. Closing the parent pipe stops the helper. A ten-second parent-loss watchdog bounds a stuck event loop; normal Go stop joins the reader/process and reports missing final coverage or forced termination as errors. The product persists the coordinator identity before helper startup and the helper kernel birth identity before sending configuration. It joins Android shutdown before draining network capture. Unexpected helper loss cancels the capture and fences further work; owner cleanup separately verifies recorded process/group absence and reserves the configured listener port while committing its receipt. Interrupted action outcomes are never replayed or declared successful by cleanup.

## Reproduction

```sh
work/android/venv/bin/python scripts/setup_http_capture.py
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/verify-http-proxy ./scripts/verify_http_proxy_runner
work/mitmproxy/venv/bin/python -m unittest integrations.network.test_mitm_capture
work/android/venv/bin/python scripts/verify_http_capture.py --without-android
work/android/venv/bin/python scripts/verify_http_capture.py
```

The setup lock is verified on macOS arm64 with Python 3.12; other host platforms are refused by the setup script pending their own dependency/runtime verification. The Android verifier requires the pinned SDK/AVD seed, signed network fixture APK, Cua runtimes, and service binary. It starts a private product service, owned test AVD and local fixture origin; it does not attach to a physical phone. `export_http_capture_check.py` feeds actual redacted external records through the pinned Cua Bench recorder and reloads the resulting dataset. That older internal verifier keeps network and product evidence in separate stores. The public verifier below stores both in the same account/run journal and exports the completed unified trace.

Reports distinguish observed proxy exchanges from controlled UI/result comparisons. A match is evidence of the tested fixture behavior, not general causal inference, native API discovery or arbitrary application compatibility. The public integration uses those same attribution limits.

## Initial internal verification

The final internal verifier passed its checks. Actual Cua-driven network fixture queries produced distinct HTTP exchanges whose protected response JSON matched the protected Android UI outcomes. The network collector recorded the admitted flows without dropped events. It also refused CONNECT and out-of-origin/unsupported requests during the Android run; these are observed proxy refusals, not identified app or process traffic. They demonstrate that the constrained proxy changes background networking and cannot be called transparent.

The standalone transport, Python addon contract and Android helper tests passed, including protected request bodies and response headers, streaming-body omission, origin/CONNECT/upgrade refusal, encrypted-at-rest inspection, normal drain and abrupt parent-process loss. The pinned dependency consistency check reported no conflicts. The live verifier exported actual redacted network rows through the pinned Cua Bench recorder and reloaded them. The product Android capture completed, the proxy listener exited, and only the test-owned AVD copy was removed.

An initial manual forwarding probe returned 502 because mitmproxy reconstructed the destination after the request-header hook. Moving the fixed alias normalization into the server-connect hook as well corrected the actual connection target. A contract test now checks both the explicit remap and refusal of an unselected destination. No passing result is inferred from that failed first probe.

Evidence: `outputs/http-capture-checks.json`, `outputs/http-capture-transport-checks.json`, and the corresponding helper/dependency/Go test reports. These internal checks are separate from the public integration results below.

Run the documented tests against isolated, explicitly authorized fixtures. Private deployment and preservation observations are not included in this source snapshot.


## Public Android configuration and access

Start the service with the pinned network Python and helper paths:

```sh
--http-network-python "$PWD/work/mitmproxy/venv/bin/python" \
--http-network-helper "$PWD/integrations/network/mitm_capture.py"
```

An immutable owned-emulator environment opts in with both fields:

```json
{
  "android_http_proxy": {"kind": "http", "address": "10.0.2.2:17345"},
  "android_http_capture": {
    "origins": ["http://10.0.2.2:7345"],
    "emulator_host_alias": true,
    "disruptive_proxy_assurance": true
  }
}
```

The port must be at least 1024 and available on host loopback. Bind conflicts fail startup; the product never attaches to an existing proxy listener. The acknowledgement is required because unselected requests and CONNECT are refused. No network collector starts when the field is absent. USB and remote targets are rejected. The selected origins, alias option and proxy preference are part of the saved interactive authority binding.

Ordinary `evidence.search` exposes flow metadata, with its URL filter matching only the public origin for `network.http.flow` records. Private paths, queries, headers and bodies are not searched. Original flow records require the separate `evidence.network` grant and operation, using `event_ref=run/event`. API, CLI and MCP (`evidence_network`) use the same account boundary. `evidence.artifact` and the default reader grant do not grant network-original access. Revocation also applies to historical originals. Owner access remains available under the program's owner authority.

Capture records persist `http_observer` ownership and closed status. Terminal coverage merges network counts, omissions and limitations under `http-proxy`; a missing final helper summary is a failure, not complete coverage. Owner `capture.verify_cleanup` can resolve the cleanup fence after an interrupted helper while preserving the failed/interrupted record and original cleanup error. A crash before helper ownership was saved additionally requires the original coordinator to be absent, because configuration was never admitted in that phase.

## Public integration verification

The public verifier is `scripts/verify_android_http_capture.py`; it uses `work/workflow-android-http-capture`, the existing pinned Android dependencies and the controlled network APK. It runs a private service and owned AVD copies. Its report is `outputs/android-http-capture-checks.json`. It exercises unified protected HTTP/UI comparisons, separate grants through API/CLI/MCP, completed Bench export, fresh saved-Go validation, a held-out job after coordinator restart, grant revocation, required-collector loss, owner cleanup, explicit opt-out and the real browser regression.

Real coordinator-crash checks cover prepared, helper-owned and listener-ready boundaries before emulator startup (`outputs/android-http-capture-crash.json`). These establish the tested pre-publication recovery cases; they do not establish all possible host crashes or application compatibility.

The public verifier passed. Protected Cua outcomes matched HTTP response originals, and the completed unified Bench dataset reloaded actual rows and pixel-identical images. Fresh saved-Go comparisons and a held-out job after restart passed. Required-helper loss produced an interrupted capture, refused actions/new work and was resolved only through owner cleanup. Opt-out produced no HTTP flow records, and the browser regression passed. Discovery reported refused CONNECT and other requests; no app identity is inferred for them. Test-owned AVD copies were removed only after terminal cleanup checks. Provisioning can require substantial disk space; check available capacity and preserve existing environments and evidence before running it.

The final public integration change passed the full Go race suite, `go vet ./...`, and the Android and network helper tests. A final-build check reopened the completed private evidence state and verified origin-only search through API/CLI/MCP, private path/query omission and cross-account isolation (`outputs/android-http-capture-search.json`). The real emulator run used the preceding candidate; subsequent production changes were limited to public-origin search filtering and its capability description.
