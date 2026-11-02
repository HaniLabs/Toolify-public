# Spaces-owned browser capture

The Linux host route is now covered separately in [linux-browser.md](linux-browser.md), including its private embedded registry and explicit synthetic-click policy. The Mac setup and historical evidence below remain applicable.

Browser environments may opt into `browser_runtime: "spaces"` through `environment.put` or `account.create`. Omission preserves the direct Driver 0.37.0 route. The choice is immutable and is retained across service restart. Spaces capture uses the configured local macOS Cua Spaces runtime (CLI/runtime 0.7.0, Driver 0.38.0), isolated profiles, the existing Cua action API, protected CDP evidence, tasks and saved workflows. It does not initialize Keyvault or request a saved password.

## Configuration and use

Configure these absolute startup paths:

```sh
work/workflow serve \
  --browser-spaces-cua '/absolute/path/to/Cua Spaces.app/Contents/MacOS/cua' \
  --browser-spaces-runtime '/absolute/path/to/Cua Spaces.app/Contents/MacOS/cua-spacesd' \
  --browser-spaces-home '/absolute/path/to/private/existing-cua-home'
```

The Cua daemon must already be running at that home's `cua.sock`. The service never starts the shared daemon or initializes/unlocks its vault. `capabilities.spaces_browser` reports configuration; actual admission checks the executable versions, private directories and existing socket. Missing or invalid configuration fails clearly. Product runtime/profile storage is fixed under the service's private `spaces-browser/` directory; callers cannot select a runtime binary, host, token, socket or profile path.

An owner may create an account with:

```json
{"id":"example","origins":["https://example.com"],"browser_runtime":"spaces"}
```

`account.create` creates a new isolated persistent profile and grants no delegated access. Alternatively, use `environment.put` with `kind:"browser"`, the runtime field, origins and an optional named `profile`, then `account.put`. Existing capture/action/stop, task, workflow, schedule and evidence operations apply their normal account permissions. Explicit capture binding overrides remain refused. API, MCP and CLI share the same route.

Each capture launches its own authenticated literal-loopback `cua-spacesd`, registers that exact endpoint through the configured Cua daemon and launches a Driver-owned browser. The browser is bound by native PID/window and exact session-scoped target/tab identifiers. Interaction stays in Cua; the existing observer endpoint adapter supplies CDP capture. Browser settings, graceful profile shutdown and account-specific named profile storage reuse the existing code. Public capture provenance records Driver 0.38.0 and the selected runtime. Named profile names remain unique across product environments.

## Ownership and interrupted preparation

The service durably records these phases before allowing the next step:

| Phase | Recorded boundary |
| --- | --- |
| `not-started` | Capture admitted; no control-server launch enabled. Bounded read-only runtime metadata/configuration checks may precede preparation. |
| `prepared` | Private runtime directory and profile root recorded before starting `cua-spacesd`. |
| `runtime-started` | Exact private runtime PID and kernel birth identity recorded. |
| `client-started` | Exact MCP client identity recorded before endpoint registration. |
| `dispatch-enabled` | Exact registered Space recorded before browser launch. |
| `browser-owned` | Browser process, group, profile and matching controller identities recorded. |

Ownership remains private state, not public capture output. The shared Cua daemon is never listed as a disposable controller. The `prepared` phase covers a crash between runtime launch and receipt of its PID; recovery scans the recorded runtime directory and profile root for surviving processes. `not-started` is a durable no-dispatch marker. Malformed or absent ownership is not guessed.

Normal teardown gracefully closes the exact browser, ends its session, removes the registration while the runtime still occupies its port, then exits the MCP client and private runtime. On restart, incomplete captures become interrupted and retain a cleanup fence. `capture.verify_cleanup` is owner-only and read-only: it refuses live controllers, browser/profile processes, incomplete ownership or active account work. Once quiescence is proven it appends a separate receipt, preserves the historical error/interruption and permits new work. It does not kill processes, restart a daemon, replay actions, prove the prior action outcome, repair profiles or automatically remove stale registrations after a crash.

Six actual coordinator `SIGKILL` cases passed at the phases above. The test harness explicitly stopped only its own recorded surviving processes; the public verification operation did not signal them. Every case preserved interruption and fenced admission, then admitted and cleaned up a fresh capture after successful owner verification. These results are local macOS evidence, not remote-host or cross-platform crash guarantees.

## Measured behavior

Public verification covers API/MCP/CLI capture, protected ownership, owner onboarding, restart/reopen, controlled cookie handoff and identity recovery, delegated interactive Go, grant refusal, protected validation, scheduling and revocation. The authenticated catalog verifier passed three fresh UI/Go comparisons, rejected server-expired sessions and the wrong fixture identity, then resumed the same saved job after the correct identity was restored. This is controlled fixture authentication, not Keyvault password use or a production provider claim.

A separate task check verified pause/continue in the same browser, refused navigation during pause, completed against fresh protected visible JSON, and drained capture cleanup. Read-only browser snapshots remain available while paused, as on the existing direct route. The direct Driver 0.37.0 path separately passed three fresh browser/Go comparisons. The full race suite and vet passed.

Reports:

- `outputs/spaces-browser-product-checks.json`: 14 public/runtime checks from the completed product run.
- `outputs/spaces-browser-crash-checks.json`: six actual coordinator-kill cases.
- `outputs/spaces-browser-auth-go.json`: controlled authenticated handoff and recovery.
- `outputs/spaces-browser-interactive-go.json`: delegated saved interactive Go, scheduling and revocation.
- `outputs/spaces-browser-task-checks.json`: task pause/continue and protected completion.
- `outputs/spaces-browser-public-direct-regression.json`: existing direct-route regression.

Reproduce with the pinned signed Cua Spaces package available in the workspace:

```sh
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build \
  -o work/workflow-spaces-public ./cmd/workflow
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go test -c \
  -o work/spaces-browser-service-tests ./internal/service
work/venv/bin/python scripts/verify_spaces_product.py
```

The verifier uses test-owned provider state and controlled accounts. Deployment-specific configuration and private observations are not included in this source snapshot.

## Cua and Keyvault boundary

The initial signed-package assessment passed 15 isolated browser checks (`outputs/spaces-browser-binding-checks.json`), followed by 11 internal Go adapter checks (`outputs/spaces-browser-adapter-checks.json`). It established that Spaces Driver 0.38.0 can exactly bind browsers it launches. For a separate browser launched by direct Driver 0.37.0, endpoint detection succeeds but exact-window binding refuses `browser_consent_required`: detecting a PID-owned endpoint does not grant profile access in another Driver instance. The product therefore uses the owned-Spaces route; it does not bypass that refusal.

Saved-password requests, local approval coordination, exact-origin login, identity/challenge recovery using Keyvault and production authentication handoff remain unfinished. The earlier canceled vault initialization was not retried. See `keyvault-readiness.md` for provider packaging and the consent boundary. Windows/Linux browser hosts, remote Spaces and generic production authentication are not validated by this local implementation.
