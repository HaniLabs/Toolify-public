# Durable macOS discovery tasks

A `macos-native` account can run the existing natural-language task lifecycle through API, MCP and CLI. The external agent chooses grounded Cua actions; the service does not generate an action plan or run a hidden model. The configured app and window remain shared host state. This feature does not establish app-account isolation or authentication.

Create a task with `description`, `max_actions` (1..1000, default 100), and an exact expected accessibility outcome:

```json
{
  "account_id": "native",
  "description": "Look up red products and verify the catalog result.",
  "max_actions": 20,
  "expected": {
    "desktop_ui": {
      "window_title": "Workflow Native Catalog",
      "nodes": [{
        "name": "Result",
        "role": "AXStaticText",
        "value": "{\"items\":[{\"name\":\"red notebook\",\"stock\":3}],\"query\":\"red\",\"total_stock\":3}"
      }]
    }
  }
}
```

The `desktop_ui` contract is shared with Linux tasks. On macOS, `name` selects an exact AX label and `role` is an exact AX role. One to sixteen distinct selectors are allowed; optional `value` requires an exact string. Each selector must match exactly one positive-area node fully inside the configured window in the returned tree. This is a bounded accessibility predicate, not general visual interpretation, application-wide uniqueness, or a guarantee of the underlying business effect.

After `task.start`, `task.action` accepts `desktop_snapshot` and `desktop_act` with the same arguments as [native capture](macos-capture.md). A press can have unverifiable delivery; observe the result instead of retrying the press automatically. `task.complete` takes `outcome_evidence`, the successful snapshot action's `evidence_ref`. Completion requires the current protected tree, matching task/session/process/window and action linkage, a non-truncated observation no older than 30 seconds, and no later action. Raw artifact contents, not caller-supplied outcome values or ordinary redacted metadata, establish the result. `elements_complete:false` is retained and never converted into a universal completeness claim.

The account must grant both the requested task operation and `evidence.artifact` for native actions, Continue and completion. Operator controls are owner-only. `task.takeover` waits for the active action to settle and pauses agent mutations. The operator console shows the exact app image, supported text fields and press controls. Each operator action refreshes the view and consumes one of a separate 100-action allowance. `task.continue` performs a fresh observation in the same session before returning to running; it does not verify sign-in. Agent observations while paused still consume the agent budget. Continue uses that budget and the existing maximum of three recovery attempts.

Completion closes the Cua session and drains its private proxy before reporting success. Cancellation waits for teardown; account disconnect/revocation uses the existing cancellation coordination. The app and shared daemon persist. Restart preserves completed outcomes and marks unfinished tasks interrupted; it does not replay actions. An uncertain native cleanup still requires the [owner recovery proof](macos-native-recovery.md).

## Reproduction and limits

Use the configured signed CuaDriver 0.37.0 daemon with existing grants and the AppKit fixture from `scripts/setup_macos_fixture.py`. Build and run:

```sh
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/workflow-macos-tasks ./cmd/workflow
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/verify-macos-console ./scripts/verify_macos_console
work/venv/bin/python scripts/verify_macos_tasks.py
WORKFLOW_TEST_GO="$PWD/work/tools/go/bin/go" GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go test -race ./...
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go vet ./...
```

The current run passed 18 checks. The verifier owns a private service, uses Cua to operate the owner console, changes the native catalog query, checks empty and nonempty results, exercises permissions/pause/staleness/budgets/cancellation/disconnect, and checks persisted completion through API/MCP/CLI after restart. It then runs the browser and saved Go regression. See `outputs/macos-task-checks.json`, `outputs/macos-task-console.png`, and `outputs/macos-task-browser-regression.json` for the actual result. A first attempt correctly refused a truncated final snapshot despite matching visible values. The harness now allows up to five fresh observation attempts; it never retries a mutation or accepts truncated evidence.

Saved macOS interactive workflows now support a declared input/button/JSON operation; see macos-workflows.md. Application authentication, Apple Events/instrumentation, automatic discovery/repair, broader operations and general native outcome evaluation remain separate work. Controlled fixture checks do not prove production interoperability.
