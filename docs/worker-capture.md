# Dedicated worker evidence

Browser environments may opt into `cdp-workers` alongside `cdp-network`, `cdp-console` and `cdp-resources`. Omitting `collectors` still enables only the three page modules. Existing environments are immutable; create a new environment to select worker observation.

```json
{"operation":"environment.put","arguments":{"id":"worker-browser","kind":"browser","origins":["http://127.0.0.1:7322"],"collectors":["cdp-network","cdp-console","cdp-resources","cdp-workers"]}}
```

The observer uses the existing Cua-owned page's CDP connection. It obtains the page's actual protocol target ID with `Target.getTargetInfo`, then calls `Target.setAutoAttach` with a dedicated-worker filter, flattened sessions and `waitForDebuggerOnStart: false`. Unsupported attachment or missing page identity fails capture startup. It does not discover arbitrary browser targets or attach to existing user profiles. Cua continues to own UI interaction.

This follows the protocol's directly related target semantics recursively on admitted worker sessions, with at most four worker levels below the owned page. It does not establish an OS process tree: `process_id` remains the Cua-attested browser owner PID, with no renderer/helper PID or thread attestation. See the official [Target protocol definition](https://github.com/ChromeDevTools/devtools-protocol/blob/master/json/browser_protocol.json) for the attachment and session contracts.

## Evidence and discovery

Admitted workers receive their own Network, Runtime and Debugger observation domains according to the selected page modules. Page resource-tree reads remain page-only. Protocol body/source reads are sent to the exact session that produced the request or script ID. Replies from another session cannot satisfy a pending request.

Evidence includes `target_id`, `target_type` and, for workers, `session_id`. These identify observer targets, not authentication sessions. Request IDs and script IDs retain their original protocol values. Each target has its own source-clock mapping and request/action associations. Searches accept exact `target_id` and `session_id` filters in addition to account, run, process and request filters; normal account authorization still applies. Completed Bench export preserves these event fields.

`operations.discover` joins request, response and body evidence within the same account/environment/run/browser PID/**target/session**. Dependency candidates cannot cross those boundaries merely because a request ID or scalar value is equal. Different targets may contribute independently observed matches to the same operation candidate. Every dependency remains inferred; timing and exact values do not prove causality. Cross-worker messages, page-to-worker dataflow and execution stacks spanning targets are not reconstructed.

Worker lifecycle events are `Target.attachedToTarget`, `Target.observerReady` and `Target.detachedFromTarget`. Attachment records the parent target, parent observer session and worker depth; readiness reports domain setup success and recursive attachment failures. A detached target may have unavailable bodies, reported explicitly. `Target.omitted` describes rejected targets. Completed coverage includes per-worker module status, event/storage-drop counts, final observed state and missing-data counts. Account-scoped capture records preserve the coverage; ordinary coverage-event redaction may mask nested keys named `session_id`, while top-level event IDs remain available for linking.

## Scope and bounds

- Only dedicated workers whose attachment is announced by the owned page or an already admitted worker session and whose initial script URL has a configured HTTP(S) origin are admitted. Other tabs, shared/service workers, out-of-process frames, blob/data workers and native helpers remain outside coverage.
- Workers are never paused to wait for the observer. Traffic or execution before domain enable can be missed, including initial script loading. Domain enable may replay existing scripts or console state; the recorder does not invent their original execution time.
- At most 16 worker sessions are admitted over one capture across all parents and depths, including workers that have detached. Depth is bounded to four worker levels; deeper attachments are reported as omitted. Rejected targets receive no observation domains or extraction workers. Their protocol attachments remain until auto-attachment is disabled at stop: detaching one earlier can cause Chrome to reattach it repeatedly. The 16-session bound applies to admitted observer state, not the number of workers the application creates.
- The page and all workers share the **128-source** and **4,096-extraction** capture budgets. Source/body payloads remain capped at 1 MiB. Each admitted target has four extraction goroutines and a 64-entry queue, so there are at most 68 extraction goroutines for the page plus 16 workers. Captured source identity includes the observer session; identical script IDs across targets do not alias.
- Stop closes admission, waits for pending target setup, stops domain observation, drains accepted reads across workers concurrently, detaches workers and closes the transport. Events arriving after each target's stop boundary are counted as missing. Stop is idempotent. Detachment/disconnection makes pending reads fail explicitly.
- Redaction, encrypted originals, origin-restricted source access and explicit artifact permissions apply to workers as to the page. No object/property evaluation, debugger execution control or script injection is used by this collector.

## Reproduction

Build the service and run:

```sh
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -race -o work/workflow-workers ./cmd/workflow
work/venv/bin/python scripts/verify_workers.py
```

The self-contained harness starts a private service and public read-only fixture on allocated loopback ports. Real Cua actions invoke two dedicated workers. The check verifies per-target requests, JSON bodies, redacted console values, exact captured script bytes, target-scoped MCP retrieval, account isolation, worker termination, blob-worker omission and opt-out behavior. Worker-derived prerequisites reference four evidence events within one target/session. Three fresh worker-driven outcomes validate the previously agent-authored two-request Go workflow; a normal brokered job then completes without a browser or model call. The same API implementation is reused deliberately; the harness does not generate Go.

The harness exports the discovery run through the pinned upstream Cua Bench recorder, reloads it and verifies target/session/request identities. It stops its browser captures, service and fixture. The report is `outputs/worker-capture-checks.json`. This experiment does not establish production provider behavior, cross-platform native instrumentation or general causal inference.


## Nested worker verification

`cdp-workers` now requests the same non-pausing, dedicated-worker-filtered auto-attachment on each admitted worker session. The flattened event envelope supplies the announcing parent session; unknown parents and detaches announced by a non-parent are refused. All workers remain in one root-owned registry, sharing the existing source/extraction budgets and 16-session cap. The protocol describes recursive use of `setAutoAttach` in its [primary definition](https://raw.githubusercontent.com/ChromeDevTools/devtools-protocol/master/json/browser_protocol.json).

Completed target coverage adds `parent_target_id`, `parent_session_id`, and `depth`. These are protocol relationships, not an attested OS process tree or proof of application causality. If a parent detaches without individual descendant detach events, descendants are closed with `parent_detached` state and `Target.observerClosed` evidence. A later actual detach remains a separate protocol observation; already observed detach state is not downgraded. Late network/resource events from closed sessions are excluded and counted. Nested attachment setup failures leave that worker's successful observation domains usable but mark recursive coverage unavailable.

The self-contained nested check uses one page-owned parent worker and two child workers. Real Cua queries exercise both children; the verifier checks source bytes, per-session bodies, parent lineage, closure, scoped retrieval, redaction, opt-out behavior and upstream Bench roundtrip. Two inferred same-target dependencies support reuse of the existing agent-authored two-request Go workflow, then three fresh nested-worker outcomes validate it and a held-out routine broker run completes.

```sh
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -race -o work/workflow-nested-workers ./cmd/workflow
work/venv/bin/python scripts/verify_nested_workers.py
```

The report is `outputs/nested-worker-capture-checks.json`. An initial fixture run still alternated over two parent indices after being changed to one parent; the second query therefore targeted an absent worker. The final fixture dispatches over its actual parent count. Four-level depth refusal, unknown-parent rejection and descendant closure without an individual protocol event are exercised by transport tests. The real browser fixture measures two levels; it does not establish every possible depth or application topology. Shared/service/blob workers, cross-target message dataflow, renderer/helper PIDs and other tabs remain outside coverage.
