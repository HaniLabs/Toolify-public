> Publication snapshot of the canonical project brief, copied unchanged below on 2026-10-23. Historical capability observations are not current implementation status; see [status](status.md) and [remaining feature requests](feature-requests/README.md).

# Project brief

Updated: October 21, 2026. Project name undecided. This document consolidates the intended scope and decisions; it is not a claim that the system is already implemented.

## Goal

Let an agent complete a task through a browser, native desktop application, or Android app; record the actions and available underlying application activity; then create a small, validated Go workflow that performs the equivalent task efficiently in future runs.

Use Cua for interactive discovery and recovery. Reuse Cua Bench recording and evaluation. Add external collectors and an application-operation discovery layer. Expose saved workflows through API, MCP, and CLI interfaces, with persistent accounts and explicit permissions.

## Technology decisions

| Component | Decision or candidate |
|---|---|
| Interactive desktop/browser execution | Cua Driver and supported Cua interfaces |
| Android emulators | Reuse Cua's Android SDK/runtime integration; visual control of the emulator window is a fallback |
| Physical Android devices | Support USB and authenticated remote device hosts; evaluate ADB and scrcpy, with Appium UiAutomator2 optional for structured UI control |
| Recording and evaluation | Cua Bench trace recorder, dataset format, local viewer, and task evaluators |
| External evidence | Pluggable collectors feeding a shared evidence model |
| Browser evidence | CDP; chromedp is the proposed Go library |
| Network collection | Evaluate mitmproxy for process/device capture and decoded supported traffic |
| Native instrumentation | Platform collectors; Frida optional for targeted function instrumentation |
| Backend and saved programs | Go |
| HTTP execution | Replaceable transport; standard Go HTTP initially; tls-client/uTLS are optional compatibility candidates |
| Agent access | MCP |
| Playwright | No required direct dependency initially; reused components may have their own dependencies |

Cua is selected for interaction. Browser Use, Skyvern, and OpenBrowser are not required dependencies. Credential storage, deployment packaging, and specific collector bindings remain implementation decisions.

OpenAdapt is excluded from the architecture. Cua handles interactive discovery, fallback and recovery; our Go workflow system owns saved execution and outcome validation. No OpenAdapt runtime, capture dependency, workflow format or adapter is planned. Its research assessment below is retained for reference only.

## Accounts and credentials

Reuse assessment correction: Cua Driver provides persistent named browser profiles and existing-profile attachment. The broader Cua Spaces/daemon stack also provides Keyvault, saved-password site login, account selection, consent/unattended rules and session transfer. Evaluate these existing facilities before implementing credential storage or login delivery. Our service should primarily coordinate account-to-profile mappings, workflow access, verified sign-in recovery and Go authentication handoff. Generic API-key delivery to standalone Go programs and Android account support remain unverified.

Packaging constraint: the inspected `cua-keyvault` crate is FSL-1.1-MIT, and its SDK integration expects an installed Cua app/daemon. Its enterprise embedded path is a disabled seam, not an available standalone feature. Treat reuse through installed Cua and embedding a replacement vault in our own distribution as separate decisions. This capability review did not exercise live credential access.

Sources: [Cua Keyvault](https://cua.ai/docs/spaces/guides/keyvault), [site login tools](https://cua.ai/docs/spaces/reference/agents#request_site_login), [persistent profiles](https://cua.ai/docs/cua-driver/guides/browsers), [Keyvault embedding boundary](https://github.com/trycua/cua/blob/88b4b63fdf36b611bbc00c287840e821b649c193/libs/cua/crates/cua-keyvault/src/embedded.rs), [component license](https://github.com/trycua/cua/blob/88b4b63fdf36b611bbc00c287840e821b649c193/libs/cua/crates/cua-keyvault/LICENSE).

- Support multiple accounts for a service and persistent account-specific environments.
- Add accounts through sign-in, secure credential entry, or supported imports/vault integrations. Direct Apple Passwords or Chrome vault integration is not established.
- Reuse stored passwords and API keys without placing secrets in chats or source code.
- Grant each app or agent access to selected accounts and actions. An agent may use accounts 1 and 2 while an application can use only account 2.
- Apply permissions to credentials, profiles, device environments, workflow execution, and evidence retrieval.
- Support updating credentials, revoking access, and disconnecting accounts.
- Prevent conflicting simultaneous operations on shared account/session state.

## Environments and profiles

Support browsers and native applications on Windows, macOS, and Linux, plus Android emulators and physical devices. Each adapter must advertise available interaction, capture, persistence, and takeover capabilities.

Persist browser cookies/storage and Android application state. Isolate accounts through separate browser profiles, emulator instances, or independently isolated application data. Do not assume a shared physical device offers arbitrary per-account isolation.

Allow direct connections or a selected proxy per supported environment. Support separate VPN routes where deployment networking permits them. Persist supported browser settings such as viewport, window dimensions, language, timezone, and display settings. Allow configurable variation while retaining the selected configuration for repeatable runs.

Preserve genuine issued session state. Browser identity settings and specialized HTTP transports do not guarantee undetected automation or valid authentication. Emulator support does not imply an app accepts emulation; physical devices do not guarantee acceptance of automation either.

## Authentication recovery

1. Check session validity and verify the active account.
2. Attempt authorized sign-in if necessary, with bounded retries.
3. Pause for 2FA, passkeys, or another challenge that requires the user.
4. Present Complete sign-in and expose the same browser/device session.
5. After Continue, verify successful authentication and the correct account.
6. Persist updated state and resume the interrupted operation.

Use this process for interactive tasks and generated workflows. Authentication state may not transfer from a browser/device into an independent HTTP client; validate that transfer per workflow.

## Interactive discovery

Accept a natural-language task, select an authorized account/environment, and use Cua to attempt the task. Support inspection, data entry, content retrieval, availability checks, and authorized transactions. Permit user takeover and return of control. Capture evidence throughout and verify meaningful outcomes.

Do not build a replacement computer-use framework. Reuse Cua's existing controls and Android interfaces, adding adapters only for demonstrated gaps.

## Application-operation discovery

Connect an agent's action to available application API calls, IPC, selected internal functions, OS activity, network exchanges, and resulting state changes. Infer a parameterized operation from that evidence, then generate code through the most stable available interface.

The process is:

1. Record action ID, target, input values with secrets masked, and UI state before execution.
2. Observe relevant application and helper-process activity before and after the action.
3. Correlate events using process/thread identity, request/activity IDs, stacks where available, and normalized timestamps.
4. Compare controlled runs with changed inputs where safe to identify field mappings and prerequisites.
5. Describe inputs, dynamic state, execution order, expected outputs, and recovery conditions.
6. Select an application API, command interface, IPC operation, HTTP sequence, or interactive fallback.
7. Generate and validate a Go implementation against the actual resulting state.

Distinguish explicit causal links from inferred associations and timing-only proximity. A UI click does not necessarily invoke a public API. In-process methods may have no observable IPC or OS event. Raw pointers, handles, and one-time request values are not reusable workflow inputs.

## Collector matrix

These are candidate integrations to validate, not promises of universal capture.

| Environment | Collectors | Evidence and limitations |
|---|---|---|
| Browser | CDP/chromedp | Network events, supported bodies, initiators, DOM, scripts/resources, console events; capture must start before relevant activity |
| Windows native | ETW, UI Automation observations, application/COM/RPC adapters; optional Frida | Process/thread activity, supported provider events, application APIs and selected function arguments; ETW does not log every COM method with decoded arguments |
| macOS native | Accessibility, Instruments, unified logs/signposts, Apple Events/application adapters; optional Frida | UI, instrumented operations, supported network activity and scriptable interfaces; protected processes and platform permissions limit visibility |
| Linux native | AT-SPI observations, D-Bus monitoring, tracepoints, eBPF/uprobes; optional Frida | UI, permitted IPC, process/syscall/function events and networking; kernel support and privileges vary |
| Android emulator or physical device | Cua/ADB interaction, logcat, Perfetto/ATrace, supported UI and app instrumentation | Input, rendering, available IPC/process events and diagnostics; visibility depends on device and application configuration |
| Cross-platform network | mitmproxy process capture or device routing; packet/connection capture where appropriate | Supported decoded traffic and connection metadata; encryption, pinning, protocol support, helper processes and capture topology limit completeness |

Physical-device operation should support a USB-connected device host and authenticated remote control of that host. ADB/scrcpy support device control and screen recording; they do not themselves provide every network or internal application trace. Do not expose device debugging directly to an untrusted network.

Collect relevant child/helper processes and preserve attribution uncertainty for shared services. Clearly distinguish connection metadata, captured encrypted bytes, decoded requests, and application-level semantics.

## Cua Bench integration

Reuse the existing recorder through env.tracing.record(event_name, data_dict, data_images). At Cua commit 88b4b63fdf36b611bbc00c287840e821b649c193, the synthetic bridge has been verified through the actual recorder, saved dataset and existing local trace viewer. A separate synthetic producer process emitted six external events; all eight total rows and a synthetic screenshot appeared in the viewer. Real collectors and ongoing live insertion remain to be integrated.

External collectors emit events into a local queue/socket. A Python bridge serializes them into the active Cua trace. Flush events before saving. Support post-processing merges into the same dataset schema where live insertion is unnecessary.

Preserve run, trajectory, action, request, process and thread IDs; source timestamps; normalized timestamps; sequence numbers; and the basis for each relationship. The existing record method timestamps ingestion, so source time needs its own field or a dataset merge for chronological ordering.

Store large original traces, bodies and resources separately. Add selected events, summaries, hashes and artifact references to Cua Bench. Do not flood its JSON viewer with every low-level system event.

Initial target: completed traces in cb trace view. Arbitrary external-event behavior in cb trace traj is not established. Live updates, rich attachment previews and linked platform-trace navigation are later viewer extensions.

## Evidence storage and access

Capture actions, screenshots, UI snapshots, available client resources, network metadata/bodies, device logs and native events. Retain capture configuration, tool versions, clock mapping, dropped-event counts and missing-data reasons.

Redact secrets from ordinary agent-visible evidence. Store necessary session material separately with encryption, scoped access and retention controls. Allow inspection and deletion. Keep raw artifacts local by default and make export explicit.

MCP must support bounded searches and retrieval by account authorization, run, action, event type, process, URL, request and resource. Evidence search should return provenance and coverage limitations alongside results.

## Generated Go workflows

The LLM/agent authors the Go source. It uses the task description and evidence retrieved through MCP to understand the operation, identify parameters and prerequisites, choose suitable interfaces, write the implementation, and revise it after validation. We are not building a deterministic trace-to-Go compiler. Wiretrace and other analysis tools provide observations and candidate relationships to the agent; they do not replace its reasoning or code authoring.

Our system supplies evidence tools, optional templates and SDK helpers, the standard Go build toolchain, a constrained execution environment, validation facilities, versioning and a workflow runner. References in this brief to the Go generator or generation system mean this agent-driven authoring process and its supporting tools. Compiling the generated source into an executable uses the ordinary Go compiler.

Generate small, parameterized programs with structured inputs/outputs, permission requirements, prerequisite state, current authentication references, timeouts, bounded retries and outcome checks. Store source, build metadata, executable, evidence references and version.

Support four execution modes:

- HTTP-only: Go calls validated endpoints without a GUI environment.
- Application API/IPC: Go invokes an application's supported automation interface, SDK, local command or IPC, potentially using a platform helper.
- Hybrid: Cua prepares/recover sessions or application state; Go performs suitable operations.
- Interactive: Cua executes tasks that cannot reliably use another path.

An application API workflow may still require the app installed and running. Helpers may use another language where an SDK requires it; Go remains the workflow entry point and orchestration preference. Compilation alone does not make generated code trusted: execute with constrained secrets, destinations, filesystem access and runtime budgets.

Avoid a model call on every normal run. Reinvoke an agent for discovery, failures or repair. Repairs create new versions and must be validated before replacing a working workflow.

## Validation and consequential actions

Reuse Cua Bench task/evaluator concepts for controlled tests. Compare outcomes, not just matching packets or HTTP success codes. Test changed inputs, fresh sessions, account isolation, expiry, cancellation and failure recovery. Preserve whether each dependency was observed, inferred or verified.

For purchases or modifications, apply explicit action limits, verify target/account/final details, and record confirmation. Check the outcome of an uncertain submission before retrying. Do not repeat irreversible production actions just to benchmark the system.

## API, MCP and operations

Expose account/environment selection, capture start/stop, evidence queries, workflow creation/build/validation, execution, scheduling, cancellation and recovery. Use asynchronous jobs with queued, running, needs-sign-in, needs-approval, completed and failed states. Supply takeover controls and structured results. Audit execution and evidence access.

## Existing projects to evaluate before building overlap

- [OpenAdapt](https://github.com/OpenAdaptAI/OpenAdapt): evaluated and excluded. Its UI replay and verification machinery does not justify an additional runtime and workflow format for our Cua + Go architecture.
- [agent-browser derive-client](https://github.com/vercel-labs/agent-browser/blob/main/skill-data/derive-client/SKILL.md): documented HAR-to-standalone-client workflow. Evaluate as a reference for web operation discovery; it is an agent workflow, not proof of a general native-app compiler.
- [Backchannel](https://github.com/majormel/backchannel): mitmproxy-backed HTTP capture with JSONL, API and MCP inspection. Evaluate collector/MCP reuse.
- [Wiretrace](https://github.com/navilansanthanakrishnan/wiretrace): HTTP-derived API discovery with OpenAPI and MCP export; documented platform constraints require review.

These remain research candidates, not adopted dependencies or audited endorsements. The implementation review and bounded offline checks below supersede the earlier documentation-only assessment. No single inspected project has established the full combination in this brief.

## Packaging and upstream strategy

Create an independent open source project using Cua. Prefer adapters and pinned dependencies over a permanent fork. Contribute broadly useful evidence hooks, source timestamps, artifact registration and viewer improvements upstream. Check exact component licenses: Cua Bench and Cua Driver Bench are different packages.

## Delivery sequence

1. Evaluate overlapping projects and confirm the Cua recording bridge with synthetic external events in the existing viewer.
2. Complete a read-only browser task through Cua, capture CDP/network evidence, generate Go code and validate replay with fresh inputs.
3. Add persistent accounts, scoped app access, expired-session recovery and MCP/API execution.
4. Demonstrate one native operation through a supported application API, using platform evidence for discovery and outcome verification.
5. Demonstrate Android emulator and USB-device interaction, takeover and evidence integration.
6. Expand platform collectors, targeted instrumentation, remote device hosting, scheduling and viewer features based on measured gaps.

Success means repeatable outcomes with lower routine latency/model usage, correct account isolation, inspectable evidence and reliable recovery. Universal internal visibility, automatic understanding of every program, and undetectability are not promised.

## Core references

- [Cua](https://github.com/trycua/cua)
- [Cua Bench recorder](https://github.com/trycua/cua/blob/88b4b63fdf36b611bbc00c287840e821b649c193/libs/cua-bench/cua_bench/tracing.py)
- [Cua Bench local trace viewer](https://github.com/trycua/cua/blob/88b4b63fdf36b611bbc00c287840e821b649c193/libs/cua-bench/cua_bench/cli/commands/trace.py)
- [Cua runtime interfaces](https://cua.ai/docs/cua-sdk/reference/python/runtimes)
- [scrcpy](https://github.com/Genymobile/scrcpy)
- [mitmproxy capture modes](https://docs.mitmproxy.org/stable/concepts/modes/)
- [Frida](https://frida.re/docs/)
- [Windows ETW](https://learn.microsoft.com/en-us/windows/win32/etw/event-tracing-portal)
- [Apple Scripting Bridge](https://developer.apple.com/documentation/scriptingbridge)
- [Apple HTTP Instruments](https://developer.apple.com/documentation/foundation/analyzing-http-traffic-with-instruments)
- [D-Bus monitoring](https://dbus.freedesktop.org/doc/dbus-monitor.1.html)
- [Linux uprobes](https://docs.kernel.org/trace/uprobetracer.html)
- [Android Perfetto/ATrace](https://perfetto.dev/docs/data-sources/atrace)

## Implementation reuse assessment — October 21, 2026

Decision: retain Cua as the interactive execution foundation and Cua Bench as the trace sink. Evaluate Backchannel as a separate network collector service and Wiretrace's inference modules behind our evidence interface. Exclude OpenAdapt. Build our own operation model, Go generator/runtime, account service and cross-platform evidence orchestration, including outcome validation and Cua recovery.

### Inspected source snapshots

| Project | Commit | License inspected |
|---|---|---|
| OpenAdapt | `1efcc6ddca0659b26f4ccc24526edcacbaa1bd8a` | MIT at repository root; Flow metadata also declares MIT |
| Backchannel | `52fc8fdf98b214b314fef58592f16ed9319fba0c` | Apache-2.0 |
| Wiretrace | `6e01846c71aa25d10cb6f6008fabb5360a94332c` | MIT |
| agent-browser | `f587e26f6c4434a73baaa4cf1455d0c257636254` | Apache-2.0 |
| Cua | `88b4b63fdf36b611bbc00c287840e821b649c193` | Bench and sandbox package licenses inspected as MIT; Driver README identifies default Driver as MIT and its optional perception extension separately |

Keep package-specific and third-party notices when selecting dependencies. Cua's optional perception extension includes an AGPL-3.0-only icon detector; it is unnecessary for the proposed initial integration. These findings are a dependency inventory, not a legal analysis.

### OpenAdapt: evaluated and excluded

The following source findings explain the evaluation; they are not planned integrations. OpenAdapt has distinct UI replay and verification machinery, but its contribution does not justify adopting a second workflow runtime for this project. Outcome checks, uncertain-write reconciliation and workflow versioning remain requirements of our own execution system.

The monorepo's `packages/flow` has substantially more reusable implementation than the README alone showed:

- `jit/compile_agent.py` wraps a computer-use loop, records a first run, compiles a candidate, caches admitted programs and checks later outcomes. `ComputerUseAgent.run(request, computer)` and `CompiledAgent.recording()` are concrete integration seams.
- `jit/adapters.py` supports generic, Anthropic, OpenAI and Playwright MCP action formats plus registered dialects. Here CUA means a generic computer-use agent; it is not an existing trycua adapter.
- `backend.py` exposes a small screenshot/input protocol and additional capability protocols for structural targeting, guarded actions and identity. A Cua adapter is plausible, but must handle coordinate spaces, key/scroll semantics, synchronous versus asynchronous calls, and ensure each action is performed exactly once.
- The production surface configuration explicitly enumerates web, Windows, macOS, Linux, RDP and Citrix. Adding a Cua/Android surface involves configuration/factory and capability work, not merely implementing six methods.
- `ir.py` stores workflow bundles with typed steps or program graphs, evidence, guards and outcomes. This is a Python runtime and serialized workflow system; it does not emit standalone Go.
- `jit/authority.py` implements person, provisioned admitter-key, and signed agent-policy admission. Its implementation is more flexible than older module comments saying every admission needs a person. This is research context, not a dependency for our workflow lifecycle.
- `packages/capture` includes native structural observers for Windows UIA, macOS Accessibility and Linux AT-SPI. These are useful for human demonstrations or additional action-time evidence. First inspect what Cua Driver already exposes to avoid duplicate collectors.

The browser API optimization has strict limits. `compiler/api_proposal.py` explains supported form fields and proposes a final HTML form save; JSON/script-built submissions, WebSockets and native apps are explicitly outside that proposal path. `runtime/actuators/web_form.py` executes through the live browser request context and refreshes form/session data. This is a hybrid browser/API optimization, not a general browser-free HTTP compiler. Network capture also deliberately skips scripts and other static resources, so it cannot satisfy our complete available-resource archive requirement.

Our own execution requirements remain: verify the record after writing, check target identity, distinguish unavailable-before-submission from uncertain-after-submission, and avoid repeating a write after an ambiguous result. These checks do not require OpenAdapt. Its emitted web MCP server would also bring Playwright and the OpenAdapt runtime. Our Cua + Go path need not require Playwright.

Sources: [JIT wrapper](https://github.com/OpenAdaptAI/OpenAdapt/blob/1efcc6ddca0659b26f4ccc24526edcacbaa1bd8a/packages/flow/openadapt_flow/jit/compile_agent.py), [action adapters](https://github.com/OpenAdaptAI/OpenAdapt/blob/1efcc6ddca0659b26f4ccc24526edcacbaa1bd8a/packages/flow/openadapt_flow/jit/adapters.py), [backend protocol](https://github.com/OpenAdaptAI/OpenAdapt/blob/1efcc6ddca0659b26f4ccc24526edcacbaa1bd8a/packages/flow/openadapt_flow/backend.py), [API proposal](https://github.com/OpenAdaptAI/OpenAdapt/blob/1efcc6ddca0659b26f4ccc24526edcacbaa1bd8a/packages/flow/openadapt_flow/compiler/api_proposal.py), [form executor](https://github.com/OpenAdaptAI/OpenAdapt/blob/1efcc6ddca0659b26f4ccc24526edcacbaa1bd8a/packages/flow/openadapt_flow/runtime/actuators/web_form.py), [admission authority](https://github.com/OpenAdaptAI/OpenAdapt/blob/1efcc6ddca0659b26f4ccc24526edcacbaa1bd8a/packages/flow/openadapt_flow/jit/authority.py).

### Backchannel: strongest collector-service candidate

Reusable implementation includes mitmproxy capture, JSONL storage, SQLite flow indexing, search/comparison, HAR import/export, MCP tools, replay chains, and live flow streaming. Its Android helper can select an ADB device, configure its HTTP proxy and push a CA certificate for installation. Its Frida bridge can attach to local/USB devices, collect hook messages and attempt flow correlation. Neither feature proves every Android app can be intercepted or instrumented.

The bridge's generic native hook records pointer-like argument/return strings; it does not decode arbitrary COM methods or discover application semantics. Frida events are held in memory and stamped on receipt by the host. Correlation chooses a nearby flow by time, rather than establishing causality. A synthetic probe confirmed that its correlation helper does not recognize the capture addon's `ts` field without normalization.

Capture records headers and bodies. Private file permissions are useful but are not our account-aware encrypted vault or agent-visible redaction policy. Add run/action/device IDs, source-clock mapping, process attribution where obtainable, event persistence, retention limits and an authorized/redacted MCP facade. Expose evidence queries to the discovery agent; keep replay and mutation tools under our execution permissions.

Evaluate Backchannel as a separate collector service to isolate its dependencies and lifecycle from the Go coordinator. It declares Python >=3.13. The small pure modules tested here do not establish full Backchannel compatibility with Python 3.12. The previously observed Python-version conflict with OpenAdapt is no longer an architecture constraint because OpenAdapt is excluded.

Sources: [capture addon](https://github.com/majormel/backchannel/blob/52fc8fdf98b214b314fef58592f16ed9319fba0c/backchannel/capture_addon.py), [server/MCP](https://github.com/majormel/backchannel/blob/52fc8fdf98b214b314fef58592f16ed9319fba0c/backchannel/server.py), [Frida bridge](https://github.com/majormel/backchannel/blob/52fc8fdf98b214b314fef58592f16ed9319fba0c/backchannel/frida_bridge.py), [mobile setup](https://github.com/majormel/backchannel/blob/52fc8fdf98b214b314fef58592f16ed9319fba0c/backchannel/mobile_setup.py).

### Wiretrace: useful inference modules, not our workflow runtime

Reuse candidates: HAR import, grouping observed requests into endpoint templates, basic JSON schema inference, credential separation, response-to-request dependency candidates, and OpenAPI/Python MCP export. Its Python inference modules can process imported HAR independently of its macOS capture setup. Our offline probe successfully fed Backchannel HAR into these modules.

Important limits:

- Dataflow uses matching scalar values with length/depth/array limits. It misses short IDs, transformed values and other dependencies. A match is evidence for a candidate relationship, not proof of causality.
- Inferred dependencies appear in tool descriptions; the generated server does not automatically execute a complete dependency graph or refresh every dynamic token.
- Browser click attribution uses the most recent action in a five-second window. Imported HAR has no click attribution.
- Generated output is a Python HTTP/MCP server, not Go. Its example credentials are copied into a private JSON file; replace that with account-scoped secret references.
- Endpoint/schema inference is heuristic. Preserve the original evidence and validate generated parameter and type choices with additional inputs.
- A synthetic probe confirmed nested password values under an ordinary object key remain in example bodies: redaction is shallow. Our recursive redaction must run before agent exposure.

Prefer its inference components behind our own operation model, rather than adopting its capture process and runtime as the foundation.

Sources: [inference](https://github.com/navilansanthanakrishnan/wiretrace/blob/6e01846c71aa25d10cb6f6008fabb5360a94332c/wiretrace/api.py), [dataflow](https://github.com/navilansanthanakrishnan/wiretrace/blob/6e01846c71aa25d10cb6f6008fabb5360a94332c/wiretrace/dataflow.py), [export](https://github.com/navilansanthanakrishnan/wiretrace/blob/6e01846c71aa25d10cb6f6008fabb5360a94332c/wiretrace/export.py), [browser attribution](https://github.com/navilansanthanakrishnan/wiretrace/blob/6e01846c71aa25d10cb6f6008fabb5360a94332c/capture/src/browser.rs).

### agent-browser derive-client: reuse the procedure

The skill describes recording flows with different inputs, identifying endpoints, extracting shapes and auth requirements, generating a client and verifying it. It delegates code generation and reasoning to an agent; it is not a hidden deterministic compiler. Its text-HAR capture is useful but has per-body limits and does not by itself provide our persistent resource/archive guarantees.

Adapt the procedure to our Cua discovery tools and request Go output. agent-browser can be an optional capture helper if it can attach to the same intended session, but should not become a second independent interaction owner. Use one component to perform actions and the others to observe.

Source: [derive-client workflow](https://github.com/vercel-labs/agent-browser/blob/f587e26f6c4434a73baaa4cf1455d0c257636254/skill-data/derive-client/SKILL.md).

### Additional reuse already available in Cua

Driver has native snapshots/element-based interaction and explicit existing-Chromium-profile attachment. Prefer these before adding duplicate UI automation. Profile attachment is not a complete multi-account vault or automatic challenge-recovery service.

Cua's Android `ADBTransport` takes a serial and uses `adb -s`, so some lower-level transport code can plausibly be reused for physical devices. This was source-inspected, not tested on hardware. The emulator runtime still owns AVD creation and emulator lifecycle, so real-device discovery, leases, disconnect/reconnect and remote-host management need a separate adapter. Its low-level multitouch path calls `adb root`; do not advertise that capability for ordinary locked production devices.

Cua Bench accepted external synthetic events through its actual `Tracing.record()` implementation and persisted them as a Hugging Face dataset. A follow-up opened this format through the unmodified upstream `cmd_view` implementation and visually confirmed external JSON events and image expansion. This validates the completed-trace storage/viewer bridge, not streaming updates or a native capture pipeline. Custom action/request linking, rich artifact navigation and synchronized clock handling remain our work.

Sources: [Driver interfaces](https://github.com/trycua/cua/blob/88b4b63fdf36b611bbc00c287840e821b649c193/libs/cua-driver/README.md), [ADB transport](https://github.com/trycua/cua/blob/88b4b63fdf36b611bbc00c287840e821b649c193/libs/python/cua-sandbox/cua_sandbox/transport/adb.py), [trace recorder](https://github.com/trycua/cua/blob/88b4b63fdf36b611bbc00c287840e821b649c193/libs/cua-bench/cua_bench/tracing.py).

### Work we still own

1. Account coordination: integrate Cua profiles and evaluate its existing Keyvault/login facilities; add our workflow/account mapping, identity checks, session locking, recovery/resume and Go authentication handoff. Build additional credential storage only for demonstrated gaps or a deliberate standalone packaging requirement.
2. Evidence service: common event schema, action boundaries, source clocks, durable artifacts, capture completeness metadata, redaction and MCP authorization.
3. Platform collectors: ETW/COM/RPC adapters, macOS application/Apple Event/instrumentation adapters, Linux D-Bus/eBPF collectors, Android logcat/Perfetto/app instrumentation, and remote device hosting. Existing UI accessibility and Frida helpers cover only parts.
4. Operation discovery: separate business actions from background traffic; derive prerequisites, parameters and fresh-state dependencies; distinguish observed, inferred and experimentally verified relationships; choose stable app APIs where available.
5. Go workflow generation and execution: HTTP and native API/IPC implementations, typed inputs/outputs, session references, outcome checks, write reconciliation, constrained execution, versioning and repair. Native bindings may require platform helpers.
6. Product orchestration: API/MCP jobs, scheduling, per-environment routing/profile configuration, concurrency controls, live user takeover and promotion of validated workflow versions.

### Validation performed in this review

- Seven Wiretrace upstream tests passed for inference, HAR ingest, dependency linking and generated-tool helpers. Two capture/network tests were deliberately excluded.
- Thirty-seven Backchannel upstream HAR and mocked-Frida tests passed. A broader test selection could not collect because the full server dependencies were not installed; it is not counted as passing.
- An additional offline synthetic probe passed Backchannel HAR -> Wiretrace inference -> endpoint/dependency/OpenAPI output and Python tool syntax checks.
- The same probe used the actual Cua Bench recorder to save external network/discovery events as a dataset.
- Additional synthetic probes reproduced the Backchannel timestamp-field mismatch and Wiretrace nested example-redaction gap.
- No live interception, real device, native OS collector, Cua/OpenAdapt action adapter, full OpenAdapt runtime, or end-to-end Go generation was exercised. No undetectability or universal interception claim is established.

Next implementation experiment: one read-only Cua browser task, our action IDs, Backchannel/CDP evidence, Wiretrace-assisted operation discovery, a small generated Go client, and fresh-input result comparison. Use Cua directly for UI fallback and recovery; no OpenAdapt adapter experiment is planned.

## Synthetic recording bridge viewer verification

Completed October 21, 2026 against the pinned Cua source above. The reproduction script is `verify-cua-recording-bridge.py`; its artifacts are in `cua-recording-bridge/` beside this brief.

- A separate process emitted six JSONL events representing network request/response, Windows COM, macOS Apple Event, Linux D-Bus and Android trace observations. Every value was synthetic; no platform instrumentation or credential capture occurred.
- The bridge called the actual upstream `Tracing.record()` for each event, alongside an agent action with a synthetic image and a validation event. All eight rows, correlation IDs, nested data and the image survived save/reload.
- The script invoked the existing CLI viewer's `cmd_view` directly, importing its real helper and HTML template. Only the browser-launch callback was redirected to open the resulting URL in Codex. No upstream source was changed.
- Browser inspection confirmed every event name and nested payload was rendered by the viewer. The image rendered and expanded on click; Escape returned to the event table.
- A deliberately late source event retained its source timestamp but appeared in insertion order. Recorder timestamps describe ingestion. Clock normalization/order handling remains the bridge's responsibility.
- Attachment names remained JSON strings. Live refresh, causal navigation and rich artifact links are not supplied by this check. The viewer uses an externally hosted JSON-viewer script; the saved HTML snapshot is not fully offline self-contained.
- `checks.json` records results; `viewer.html`, `viewer.png`, `image-expanded.png` and the `trace/` dataset preserve the evidence.

Result: the completed-trace bridge into Cua's existing local viewer is confirmed. Real collectors can target this event format without requiring an initial viewer fork.
