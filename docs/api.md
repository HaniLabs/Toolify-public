# Product interfaces

Owner-only saved-password coordination is available through `auth.login.request`, `auth.login.continue` and `auth.login.get` (MCP names replace dots with underscores). Request takes `account_id`, `run_id` and current `expected_revision`; continuation additionally requires the returned product `attempt_id` and explicit `approved_in_cua:true`. The URL and exact browser are derived from the account and owned Spaces capture; overrides are refused. Cua enforces approval independently. One attempt is retained per capture, uncertainty is not replayed, and a fill does not verify account identity. The console exposes the same actions for paused sessions. Approved password delivery remains unverified on the actual empty provider. See `keyvault-login-coordination.md` for configuration, phases, cleanup and validation limits.

POST `/v1/call` with `Authorization: Bearer …` and a JSON body:

```json
{"operation":"evidence.search","arguments":{"account_id":"example","run_id":"run-id","limit":100}}
```

Success: `{"result": …}`. Errors return a non-200 status and `{"error":"…"}`. Bodies are capped at 2 MiB. Requests normally have a two-minute server deadline; capture/task startup has 390 seconds, and multi-case workflow validation has a bounded 15-minute batch deadline. Each Go execution retains its own configured limit (at most 120 seconds). The Go API/MCP/CLI client allows five additional seconds for a server response; caller cancellation still propagates. Only literal loopback listen addresses are accepted. Audit records include operation, principal, account, timestamp and success; arguments/secrets are not logged. CLI uses the same operation names. MCP replaces dots with underscores, for example `evidence_search`.

| Operation | Arguments | Behavior |
|---|---|---|
| capabilities | `{}` | Actual implemented surface and explicit unsupported modes |
| keyvault.check | `{}` | Owner-only bounded status of an explicitly configured existing Cua Keyvault; no setup, unlock, credentials, approval or login; see [keyvault-readiness.md](keyvault-readiness.md) |
| host.check | `{}` | Owner-only bounded read-only Driver version and macOS app-daemon permission probe; no prompts or desktop adapter admission; see [host-check.md](host-check.md) |
| storage.key.status | `{}` | Owner-only evidence key generation and pending-rotation metadata; rotation uses offline CLI with exclusive state-directory ownership; see [storage-key-rotation.md](storage-key-rotation.md) |
| environment.put | `id, kind:"browser", profile?, browser_runtime?:"spaces", origins:[], collectors?, capture_screenshots?, http_rules?, http_proxy?` | Owner creates immutable isolated environment; duplicate persistent profile names refused; http_proxy selects Go HTTP/identity SOCKS5 routing only, not browser traffic |
| principal.token.create | `principal, label?, expires_in_seconds?` | Owner issues an expiring local-service token; secret returned once; private-file CLI preferred |
| principal.token.list | `limit?, after?` | Owner lists metadata without secrets or digests |
| principal.token.revoke | `token_id` | Owner refuses future authentication with this token; already admitted work retains principal authority |
| account.create | `id, origins, browser_settings?, browser_runtime?:"spaces"` | Owner atomically creates an owner-only browser account and isolated persistent profile; no website authentication or agent grants; see [account-onboarding.md](account-onboarding.md) |
| account.put | `id, environment_id, principals:[], grants?, http_operations?, expected_identity?, identity_url?, sign_in_url?` | Owner maps account to exactly one environment; grants map principal to operation names |
| account.list | `limit?, after?` | Only accounts inspectable through account.get; bounded summaries and effective permissions |
| task.list/job.list/workflow.list | `account_id, limit?, after?` | Account-scoped summaries; max 100, identifier cursor; no source/input/output |
| account.get | `account_id` | Policy, revision, connection state and pending cleanup; owner can inspect disconnected accounts |
| account.access | `account_id, principals:[], grants?, http_operations?, native_operations?, interactive_operations?, expected_revision?` | Owner replaces selected principals/grants and drains all account work |
| account.revoke | `account_id, principal, expected_revision?` | Owner removes one principal; all account work is canceled and schedules disabled |
| account.disconnect | `account_id, expected_revision?` | Owner fences/disconnects account, drains work and erases executable session handoffs |
| account.reconnect | `account_id, expected_revision?` | Owner restores disconnected account; no replay or restoration of old handoffs |
| account.session.clear | `account_id, expected_revision?` | Owner clears local handoffs and drains account work; provider sessions are not revoked |
| task.create | `account_id, description, expected, max_actions?` | Create an agent-owned natural-language assignment; inspectable outcome required |
| task.get/start/cancel | `account_id, task_id` | Inspect/start/cancel durable task and owned capture |
| task.action | `account_id, task_id, tool, arguments` | Grounded Cua action with task state and budget enforcement |
| task.takeover/continue | `account_id, task_id, reason?` | Pause mutation in same session; Continue reobserves origin and configured identity |
| task.complete | `account_id, task_id, outcome_evidence` | Latest Cua snapshot must establish original task expectation |
| capture.get | `account_id, run_id` | Durable state, scope, owned PID, terminal coverage and named-profile shutdown report |
| capture.start | `account_id` | Lease environment, launch supported Cua isolated profile, bind exact tab, start CDP observer |
| capture.action | `account_id, run_id, tool, arguments` | Bracket allowed Cua browser tool, retain action evidence; 100-action default limit, or the owning task's configured budget |
| capture.stop | `account_id, run_id` | Stop/flush observer, request guarded graceful close for named profiles, close Cua session, release lease, persist coverage and profile_shutdown |
| evidence.search | `account_id, run_id?, action_id?, kind?, request_id?, url?, process_id?, target_id?, session_id?, resource?, after?, limit?` | Redacted bounded events; max 200; cursor is sequence |
| evidence.artifact | `account_id, event_ref` | Explicit grant only; retrieve unredacted screenshot or captured script/text source; authentication/network/console originals refused |
| evidence.delete | `account_id, run_id` | Owner deletes completed run and encrypted raw artifacts; live run refused |
| retention.put | `account_id, days, enabled, protect_workflow_evidence?` | Owner opt-in policy; provenance protection defaults true |
| retention.get/run | `account_id` | Owner policy status or scoped prune result with preservation reasons |
| operations.discover | `account_id, run_id` | Bounded query/JSON-body field observations and inferred response-to-request dependencies; includes event references, source-clock basis, omissions and capture coverage; never source code |
| auth.handoff | `account_id, run_id` | Protected cookie extraction plus independent HTTP identity verification; controlled loopback only |
| workflow.create | `account_id, name, description, mode:"http", source, evidence:[], allowed_origins:[], timeout_seconds, read_only, requires_auth?, transport?, operations?` | Persist new source version; refs are `run/event`; account evidence scope enforced |
| workflow.get/build | `account_id, version_id` | Retrieve version or compile with pinned toolchain |
| workflow.validate | `account_id, version_id, cases:[]` | Each case has `input, expected, outcome_evidence`; HTTP validation requires protected visible Cua content, explicit artifact permission and a completed fresh target-bound capture |
| workflow.run | `account_id, version_id, input` | Queue promoted version; returns asynchronous job |
| job.approve | `account_id, job_id, plan_digest` | Owner approves exact unexpired controlled write plan; cannot be delegated |
| job.reconcile | `account_id, job_id` | Owner independently reads an uncertain receipt; never resubmits |
| job.get/cancel | `account_id, job_id` | Observe or cancel queued/running/suspended work |
| job.takeover | `account_id, job_id` | For needs-sign-in, open sign-in URL in account's Cua session; return run ID |
| job.continue | `account_id, job_id` | Verify handoff/identity, stop recovery capture, resume same job; bounded to 3 attempts |
| schedule.create | `account_id, version_id, input, next, interval_seconds?` | Promoted workflow; UTC RFC3339 timestamp; optional minimum 60-second recurrence |
| schedule.get/cancel | `account_id, schedule_id` | Inspect persisted dispatch outcome or disable future dispatch |

Allowed capture tools: `get_browser_state`, `browser_navigate`, `browser_type`, `browser_click`. Use snapshot-returned refs; stale refs require a fresh snapshot. The coordinator supplies session/target/tab and never accepts overrides. Navigation must use an environment origin. The current capture path is intended for controlled tasks; comprehensive per-action production approval policy remains pending.

Linux desktop capture creates a `linux-space` environment through `environment.put`. The example uses a generic, valid local Space ID; replace it with a Space registered in the target Cua environment. Configure the service with absolute `--spaces-cua`, `--spaces-home` and `--spaces-state` paths.

```json
{
  "id": "linux-desktop",
  "kind": "linux-space",
  "space": {
    "name": "local:example-space",
    "window_title": "Example Linux Desktop"
  }
}
```

One account owns the entire Space. `capture.action` supports `desktop_snapshot` (no arguments) and `desktop_act` (`snapshot_id`, `ref`, `action`, optional `value`). Native UI JSON and full-Space PNGs are protected artifacts, while returned UI requires capture-action authority. Stop/disconnect preserve the app and VM; Linux tasks use `desktop_ui` predicates and paused owner controls; authentication remains unavailable. Saved interactive Go supports declared accessibility fields through `desktop_policy`; saved application-api Go supports one owner-declared D-Bus read through `dbus_policy`, with `linux_dbus:true`, matching `native_operations` grants, completed matching method evidence and fresh protected UI validation. See [linux-dbus-operations.md](linux-dbus-operations.md) for its policy, signature and lifecycle bounds, and [cua-spaces-linux.md](cua-spaces-linux.md) for measured boundaries and verification.

Agent authoring procedure:

1. Select authorized account/environment and start capture.
2. Use Cua snapshots and grounded actions, varying safe inputs; inspect resulting state.
3. Query action-linked requests/bodies and coverage. Inspect operation candidates, reject background traffic and identify dynamic state/auth prerequisites.
4. Write source with structured inputs/outputs and exact outcome checks. Submit source and evidence references; compile with workflow.build.
5. Start a different browser capture and obtain fresh-input outcomes. Validate with snapshot references; promotion is conditional on exact matches.
6. Execute saved versions without a model call. Repair by authoring and validating a new version, preserving the old one.

Authenticated accounts use an immutable expected identity and a read-only JSON identity endpoint returning `{"identity":"…"}`. The endpoint must be within the allowed controlled loopback origin. Workflow source never contains session cookies. Cua app/daemon Keyvault login is not wired up; takeover is the supported challenge/recovery route. The service's encrypted handoff persists issued material and checks validity before each run. Named browser profile file persistence is separate from verified browser-cookie persistence; see integration-gaps.md.

Job states: queued, running, needs-approval, needs-sign-in, needs-reconciliation, reconciled, completed, failed, canceled. Controlled write jobs require owner `job.approve(account_id, job_id, plan_digest)`. `job.reconcile(account_id, job_id)` reads a receipt without resubmission. A write validation request returns pending jobs rather than a completed version. Submitted intents survive cancellation/restart as needs-reconciliation; confirmed receipts remain visible even if the workflow failed. See [transactions.md](transactions.md) for the exact contract.

Tasks are durable assignments with queued, starting, running, paused/needs-sign-in, verifying, completing, completed, failed, canceled and interrupted states. A completed task is distinct from a completed workflow execution. Tasks and captures interrupted by shutdown/restart remain visibly interrupted, while historical successful tasks retain their outcome reference. Task completion is serialized with browser action execution so a concurrent action cannot make a stale snapshot look current.

Service retention covers the private evidence store only. Active runs and live auth material are always protected. Saved source/validation provenance is protected by default; setting protect_workflow_evidence=false explicitly permits expiry of that provenance. The returned preserved/deleted run lists and policy last_error expose what happened. Explicit exported Bench datasets and browser-owned profile files are not deleted by retention.

Account access policies are mutable; identity/environment mappings remain immutable. Account changes use a durable revision and pending-cleanup intent. New calls are denied during cleanup, and the response waits for admitted calls, captures and compiled jobs to settle. On caller timeout, the committed change continues; inspect `account.get` for `quiescing`, `change_pending` and `change_error`. Startup completes pending local cleanup, but unverified browser teardown remains fenced. No API currently overrides an unresolved teardown failure.

Updating account access stops all work on that account conservatively and disables its schedules; create a new schedule after authorization is restored. Explicit `grants: {"agent": []}` denies every operation, unlike an omitted entry, which permits scoped reads. Schedule creation requires both `schedule.create` and `workflow.run`, and dispatch rechecks its saved creator and account revision. Legacy enabled schedules without recorded creator attribution are disabled at startup and must be recreated. A disconnected account denies all delegated access; the owner retains history/deletion/retention inspection. Session clear/disconnect erase all `auth.handoff` originals while keeping redacted metadata. Raw network evidence and Cua-owned profile files are outside this operation; it does not perform remote provider sign-out.

Browser collectors: `cdp-network`, `cdp-console`, `cdp-resources` (all three by default), and opt-in `cdp-workers` and `cdp-websocket`. WebSocket frame packets require explicit `evidence.artifact` grants for unredacted retrieval; handshake headers remain unavailable through agent tools. See [WebSocket capture](websocket-capture.md) for shared bounds and scope. Coverage includes enabled/disabled modules, per-worker status and missing-extraction counters. Evidence search accepts exact `target_id` and `session_id` filters. Worker request/body/source identifiers are scoped to their CDP target/session; see [worker-capture.md](worker-capture.md). Resources use CDP script IDs and frame resource-tree identifiers; source reads do not issue an independent HTTP fetch. Source contents are encrypted and not returned by `evidence.search`.

`get_browser_state` can request `include_screenshot: true`. With environment `capture_screenshots: true`, each explicit snapshot also records PNGs. Action results include `images` (run/event references) and `before_state`; screenshot events contain dimensions, SHA-256 and a protected artifact reference. `evidence.artifact` returns `data` (base64 PNG) or `text` (source) with metadata. MCP renders PNG data as native image content. This permission is not part of default read-only access. Source and pixels are unredacted; raw handoffs, network bodies and console originals remain unavailable through this operation.

Every `browser_click` or `browser_type` requires a fresh snapshot with no intervening mutation. The service links that snapshot instead of re-observing and invalidating Cua refs. A structured Cua `effect: refused` is an unsuccessful action even when its MCP `isError` flag is false. Navigation captures a before-state snapshot itself. Before-state/action linkage is coordinator-observed; network/console proximity remains inferred.

HTTP broker policy, request/response shapes, credential handling, audit fields and limits are specified in [http-broker.md](http-broker.md). Broker operations require both API permission and explicit per-principal `http_operations`. Environments with HTTP rules cannot execute direct workflows. Jobs retain their original creator during recovery, and legacy jobs without creator attribution cannot resume.

The embedded operator console at `/` uses these same APIs. It does not bypass grants or create a separate session authority. See [console.md](console.md) for sign-in, takeover, credential lifetime, origin restrictions and UI verification.


## Native application workflows

The existing workflow/job/schedule operations also accept the measured application API mode. Opt in at environment creation with `native_operations: ["android.battery.read"]` on an Android emulator configured for `com.android.settings`; grant the same operation IDs per principal through the account's `native_operations` map. API grants and native operation grants are both required. Empty/omitted native grants confer no delegated native execution authority.

A native workflow uses `mode: "application-api"`, `transport: "native"`, `read_only: true`, `requires_auth: false`, `allowed_origins: []` and `operations: ["android.battery.read"]`. It still needs account-scoped source evidence and a successful ordinary build.

Native validation requires a live standalone Cua capture distinct from discovery, explicit `evidence.artifact` permission, and 2–20 distinct cases. Each case adds `native_outcome: "android.battery.percent"` or `"android.battery.full"`, cites the current protected Settings Battery snapshot action, and expects `{"value": <number or boolean>}`. The service reserves the capture and independently observes native UI before and after every execution. These fixed English Settings UI projections are not a generic Android evaluator.

Promoted versions run as ordinary asynchronous jobs. Jobs boot and close their own emulator, preserve capture/native-operation evidence, and hold the environment lease through cleanup. Schedules use this same path. Account policy changes revoke operation grants, cancel/drain work and disable recurrence. See [application-runtime.md](application-runtime.md) for reproduction, evidence and limitations.


## Android streaming evidence

`environment.put` accepts `android_logcat_stream: true` only for local Android environments. It opts into bounded main-process logcat collection alongside Cua interaction. Search `android.stream.log` or the `android.stream.process.*` event kinds using the existing run/process/session filters. Text requires explicit `evidence.artifact` permission; `capture.get` retains final collector coverage and known omissions. See [android-stream.md](android-stream.md) for attribution, clocks, budgets and reproduction.

### Browser environment settings

`environment.put` accepts optional `browser_settings` for browser environments only: `viewport` (required width, height, device_scale_factor), `window` (width, height), `timezone` (explicit IANA identifier), `locale` (Intl formatting only), and `color_scheme` (`light` or `dark`). Unknown settings are rejected. Values are immutable, persisted and reapplied before every capture. A settings receipt appears in capture-start evidence and capture capabilities. See [browser-settings.md](browser-settings.md) for bounds, host constraints and the distinction between Intl locale and browser/HTTP language.

### Browser cleanup verification

`capture.verify_cleanup` accepts the existing `account_id` and `run_id` arguments for tracked local macOS browser captures. It is owner-only, uses private recorded process/profile/controller identity, and refuses live processes or missing ownership. Successful verification retains historical errors and adds a durable receipt; it never terminates processes or resumes work. See [browser-recovery.md](browser-recovery.md).

## Android Perfetto evidence

`environment.put` accepts `android_perfetto_seconds: 10..120` for one bounded ATrace window on the owned local Android emulator; omitted or zero disables it. The raw trace includes device-wide activity. A protected report selects only the configured main process. Search `android.perfetto.report` and `android.perfetto.chunk`; explicit artifact access returns report JSON text or base64 binary chunks. Normal duration expiry leaves capture running; final coverage reports truncation and parser diagnostics. See [android-perfetto.md](android-perfetto.md).

## Language preferences

`environment.put` accepts `browser_settings.languages` for the owned page and `http_rules[].languages` for each fixed broker operation. Both take 1–6 ordered bounded language tags; weights, wildcards and header syntax are refused. Browser and HTTP preferences are independent owner declarations. Intl `locale` keeps its formatting-only meaning. See [language-preferences.md](language-preferences.md) for measured scope and examples.

Owner `account.get` responses include `permission_catalog`. Account policy/lifecycle mutations accept optional `expected_revision`; stale values are refused before mutation or cancellation. The console always supplies it. See [account-permissions.md](account-permissions.md) for the contract and measured UI coverage.

## Named workflow releases

`workflow.create` accepts optional `supersedes` for same-account/name repair lineage. Owner-only `workflow.promote` requires `version_id` and `expected_revision` (0 initially), seals a built/validated candidate and selects it atomically. `workflow.resolve` accepts `workflow_name`. `workflow.run` accepts exactly one of `version_id` or `workflow_name`; jobs resolve once and schedules stay pinned. See [workflow releases](workflow-releases.md) for rollback, permission boundaries and persistence failures.

## Bearer credential lifecycle

`account.put` optionally sets `credential_mode: "bearer"` with a fixed identity URL and expected identity. Owner-only `account.credential.import` requires a private secret, current `expected_revision` and `expires_in_seconds`; prefer CLI `credential-import --secret-file` so secrets stay out of chat/source. `account.credential.status` returns stored metadata only. Existing `account.session.clear` erases material and drains work. Only authenticated read-only HTTP broker workflows can use these accounts; identity is rechecked before execution. See [bearer-credentials.md](bearer-credentials.md) for replacement, recovery and current provider limits.

Browser environments may separately enable `host_processes: true` on macOS. The owned browser root and sampled current-user descendants are recorded with kernel birth identities, bounded parentage and inferred action timing. This is independent of the CDP `collectors` list; default is disabled. Use `process_id`/kind/action filters on `evidence.search`. See [host process capture](host-process-capture.md) for bounds, provenance and native-permission limits.

Evidence search now returns bounded `run_coverage` and `coverage_context` alongside events, including terminal limitations or explicit pending/unavailable status. Exact filters use account-scoped postings; cursors and URL substring semantics are unchanged. See [evidence search](evidence-search.md) for count/size bounds, empty-page behavior and verification.

Saved versions may declare `memory_mib` (0/omitted means 256; explicit 32–1024) for the macOS sampled resident-memory budget. The immutable budget and observed/final resident accounting appear in new execution reports; over-budget output is rejected. This is not a hard OS quota. See [memory budgets](memory-budgets.md).

Browser environments may select `browser_runtime:"spaces"` with the three `--browser-spaces-*` startup paths and an existing private Cua daemon. Capture, tasks and saved Go use an owned local Spaces runtime; default browser environments remain on direct Driver 0.37.0. Durable pre-dispatch checkpoints feed owner-only `capture.verify_cleanup`; it preserves interruption and never signals a shared daemon or replays actions. This does not request credentials or initialize Keyvault. See [spaces-browser-binding.md](spaces-browser-binding.md).

MacOS native saved reads use `kind:"macos-native"`, an exact `macos` bundle/window and immutable `desktop_policy`. Grant `desktop.read` through `interactive_operations`. Fields support exact name/role matching or explicit `match:"unique-role"` with an empty name, plus string `value` or `label` attributes. They cannot mix with `macos_policy` or `appleevent_policy`. Protected completed discovery, fresh independent validation and final re-observation are required. See [macos-read.md](macos-read.md) for selectors, bounds and the actual TextEdit verification.

Native macOS environments may opt into `host_processes:true`. The collector binds
the app kernel birth identity, observes bounded descendants, attaches inferred
Cua action timing and drains before session closure. Account-scoped evidence
queries and Bench export preserve the existing process-event schema. Native app
and helper processes are preserved. See [native-process-capture.md](native-process-capture.md).
