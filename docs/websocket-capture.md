# WebSocket evidence

Select `cdp-websocket` in an immutable browser environment's `collectors` to observe WebSocket traffic on the Cua-owned page. Add `cdp-workers` to observe sockets in admitted dedicated workers. The default collector selection remains page HTTP network, console and resources. WebSocket capture can run without HTTP collection; both modules share one Network domain enable when selected together. Cua remains the interaction owner.

```json
{"operation":"environment.put","arguments":{"id":"socket-browser","kind":"browser","origins":["https://example.com"],"collectors":["cdp-network","cdp-websocket"]}}
```

## Scope and provenance

A socket is admitted only after its `Network.webSocketCreated` event, with a nonempty request ID of at most 256 bytes and an initial URL of at most 2,048 bytes at a configured origin. `ws` maps to the exact configured `http` authority; `wss` maps to `https`. Userinfo, other schemes and other authorities are excluded. This limits observation; it does not prevent the browser from contacting other sites. Existing sockets whose creation predates capture cannot be reconstructed. Worker startup can precede observation-domain setup because workers are never paused.

The collector records creation, handshake request/response, sent/received frames, frame errors and close events. CDP names these events frames, but its WebSocketFrame type supplies an entire message; the collector preserves that browser-provided unit and does no additional reassembly. Request IDs stay scoped to the emitting target/session. Frame indices record observation order within that connection, across both directions. This is not application request/reply matching. Every event's action link, when present, reflects the action active at observation time and remains `inferred`; the action that opened a connection is not inherited by later frames. Events after close, target detach or collector stop are excluded and counted.

Handshake paired wall/monotonic timestamps align subsequent protocol timestamps within that target. Without a paired clock, normalization uses host receipt and explicitly reports the unaligned source clock. Uncertainty remains unmeasured. CDP payload encodings and lifecycle event contracts come from the [primary Network protocol definition](https://raw.githubusercontent.com/ChromeDevTools/devtools-protocol/master/json/browser_protocol.json). No packet-level visibility, message reassembly, cross-frame dataflow, causal matching, shared/service-worker coverage or WebTransport support is claimed.

## Payloads, authorization and bounds

Ordinary evidence includes redacted JSON objects/arrays from text frames, opcode, masking flag, encoded payload length, encoding and frame index. Plain text, JSON scalars and binary payloads are omitted from ordinary queries. Binary protocol payloads remain base64 in the protected packet. Key-based JSON redaction does not reliably recognize arbitrary secrets under ordinary names.

Original protocol packets are encrypted by the existing evidence store. `evidence.artifact` explicitly permits sent/received frame packets as `application/json`, with an account-scoped artifact grant. That grant authorizes unredacted application payloads, which can contain secrets. Default read grants do not include it. Handshake headers and error text stay protected; handshake artifacts are excluded from agent artifact retrieval, as are existing raw HTTP/session-handoff categories. Normal Bench export includes redacted events and artifact references, not raw frame packets.

All admitted page/worker targets share these lifetime capture budgets:

- 32 socket connections, including closed connections.
- 4,096 stored WebSocket events across lifecycle events and frames.
- 1 MiB per raw protocol event and 8 MiB total protected WebSocket protocol events.

Oversized or exhausted payload budgets retain bounded event metadata with a missing reason; they expose no parsed payload and store no raw packet. Event-budget exhaustion stops storing additional socket events, while coverage records omissions. Rejected connections do not allocate per-socket state. The CDP transport also has an existing 8 MiB inbound packet limit; larger packets can terminate observation and produce partial capture coverage. These are storage/observer limits, not browser network flow control or a claim of universal protocol loss detection.

## Reproduction and execution

```sh
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -race -o work/workflow-websocket ./cmd/workflow
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/websocket-fixture ./examples/websocketcatalog
GOMODCACHE="$PWD/work/go-mod-cache" work/venv/bin/python scripts/verify_websocket.py
```

The fixture's search results have no HTTP endpoint. Cua searches through the page socket and explicitly connects a worker socket after observer readiness. The check covers actual page/worker target attribution, handshake refusal, protected text/JSON/binary frame retrieval, recursive key redaction, socket close, disabled-module behavior, account isolation, MCP request/target filters and upstream Cua Bench identity roundtrip. It also checks persistence across a service restart.

The existing agent-authored interactive catalog Go source is reused because the observed semantic controls and output shape match. Three distinct fresh inputs are compared against protected Cua-visible outcomes, then a saved Go job runs after restart with its own Cua browser and final outcome check. The service does not infer an HTTP operation from WebSocket frames or provide a standalone WebSocket execution transport. `operations.discover` continues to return only supported HTTP candidates. The source reuse is explicit; this verifier is not a trace-to-code compiler.

An initial experiment opened the worker socket immediately at startup, before worker domain setup. Only the page socket was fully observed. The final fixture connects the worker through a Cua action after readiness; this demonstrates capture within the observation window, without claiming startup completeness. A second verifier attempt correctly hit the existing blanket network-artifact refusal. Frame retrieval now has an explicit category and permission test; handshake retrieval remains refused.

The result is recorded in `outputs/websocket-capture-checks.json`. Transport tests additionally exercise wrong origins, unknown creation, identical request IDs on separate targets, shared budgets, payload overflow, late events and Network domain deduplication. Controlled local evidence does not establish production provider authentication, cross-platform behavior or universal application semantics.
