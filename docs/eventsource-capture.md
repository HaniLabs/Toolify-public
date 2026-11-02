# Server-sent event evidence

Browser environments can opt into `cdp-eventsource` to capture native browser `EventSource` messages as they arrive, without waiting for the HTTP response to finish. Cua continues to own all interaction. The collector uses CDP Network observations, including [eventSourceMessageReceived](https://raw.githubusercontent.com/ChromeDevTools/devtools-protocol/master/json/browser_protocol.json); it does not inject scripts, replay requests or implement a separate browser controller.

```json
{
  "operation":"environment.put",
  "arguments":{
    "id":"streaming-browser",
    "kind":"browser",
    "origins":["https://app.example.com"],
    "collectors":["cdp-network","cdp-resources","cdp-eventsource","cdp-workers"]
  }
}
```

This is a configuration example, not a verified provider contract. Environment settings are immutable. Omitted collectors retain the existing page network/console/resource defaults, without EventSource message capture. `cdp-eventsource` alone enables Network observation without the generic request/body collector. Combining modules enables the Network domain once. Worker observations additionally require `cdp-workers` and its existing bounded parent/session admission.

## Admission and lifecycle

Each stream requires an observed `EventSource` request at an exact configured origin, followed by a matching URL, HTTP 200 and `text/event-stream` response. Requests already in flight when observation begins are excluded. Redirects invalidate the old response authority before checking the next URL. Chromium labels redirected EventSource requests and responses `Other`; that label is accepted only after an observed redirect whose prior response URL matches the tracked request URL. Every redirect hop must remain in the configured origin set. Unknown or reused identities without that chain cannot admit messages.

The collector records:

- `EventSource.requestObserved` and `EventSource.responseObserved`: derived lifecycle records backed by the original CDP packet. Response metadata states whether it was accepted.
- `Network.eventSourceMessageReceived`: observed message, with request/target/session identity, per-request message index, payload length, protected-packet hash and source timestamp.
- `EventSource.streamClosed`: a protocol `loadingFinished` or `loadingFailed` observation. A capture ending without one does not establish stream completion.

Request identities are scoped to their CDP target/session. Browser reconnects undergo admission again; an event ID is not used to deduplicate messages or infer continuity. The controlled reconnect check observed distinct HTTP request IDs and preserved both messages. Action links use the current observation window, remain inferred, and are not inherited from the action that originally opened a long-lived connection. Source time uses the same request's paired wall/monotonic timestamps when available; alignment uncertainty remains unknown.

## Protected data and bounds

Ordinary queries expose JSON objects/arrays with recursive key-based redaction. Scalar and non-JSON text, event names and event IDs remain in encrypted originals. Arbitrary secrets embedded under ordinary JSON keys cannot reliably be recognized by key-based redaction. Explicit `evidence.artifact` permission retrieves message packets; it does not expose the request/response originals containing authentication headers. Account authorization and the existing request, target, session and run filters apply to API, MCP and CLI access.

The page and admitted worker descendants share limits of 32 request admissions (including redirect hops), 4096 lifecycle/message records, 1 MiB per protected packet and 8 MiB total protected EventSource packets. Exceeding a bound increments a coverage omission counter; oversized payloads produce metadata without raw content or a JSON preview. Lifecycle state still advances when the record budget is exhausted. These are collector limits, not global disk/memory quotas. The existing CDP transport's 8 MiB frame bound can end observation for a larger protocol frame before per-message handling.

There is no native `fetch()` streaming/body-chunk capture, general SSE parser, exactly-once delivery, cross-target message dataflow, server loss detection, helper PID attribution, shared/service-worker coverage, or standalone SSE workflow transport. Observation scope is not browser traffic containment. Browser proxy routing still lacks a supported field in the pinned Cua Driver 0.37.0 `browser_prepare` contract; selected Go HTTP routing remains separate.

## Reproduction and measured scope

```sh
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -race -o work/workflow-eventsource ./cmd/workflow
work/venv/bin/python scripts/verify_eventsource.py
WORKFLOW_TEST_GO="$PWD/work/tools/go/bin/go" GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go test -race ./...
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go vet ./...
```

The verifier owns private service state and two loopback fixture servers. Real Cua actions exercise page and dedicated-worker streams, free-text/custom events, reconnection, a same-origin redirect and an out-of-origin redirect whose result visibly reaches the page but is omitted from stream evidence. It checks protected artifacts, header refusal, account isolation, opt-out behavior, MCP filtering, Cua Bench identity roundtrip and restart persistence.

The fixture returns catalog outcomes only through EventSource. Existing agent-authored interactive Go is reused against its matching semantic controls, with three fresh Cua comparisons and a held-out routine job after service restart. This verifies the existing interactive workflow path with streamed outcomes; the harness does not generate Go or claim a faster standalone EventSource client. Unit/transport tests additionally cover invalid response admission, unrelated redirect chains, shared target budgets, bounded payload omissions, late messages, inferred timing and single Network enablement.

Evidence is saved in `outputs/eventsource-checks.json`, `outputs/eventsource-verifier.txt`, `outputs/eventsource-tests.txt` and `outputs/eventsource-vet.txt`. An initial real run exposed Chromium's `Other` resource type after redirect; the final adapter and regression tests bind that case to the exact observed redirect chain.
