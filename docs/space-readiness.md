# Linux Space runtime readiness

The owner can call `space.check` with an existing Linux environment ID through API, MCP (`space_check`) or CLI:

```sh
printf '%s\n' '{"environment_id":"linux"}' |
  work/workflow call space.check
```

The configured Cua CLI, home and sandbox-state paths supply all runtime authority. A call cannot override those paths, select another Space, start or resume a VM, or acquire a capture. The operation is owner-only and cannot be delegated in account grants. It adds an audit entry; it does not persist a cached readiness result or modify account/capture state.

The diagnostic verifies CLI 0.7.0, queries the exact Space through `cua sb info --embedded --json`, and checks the returned target and provider-specific runtime fields. Managed local targets require VM kind and QEMU runtime; their running/ready state pair is accepted explicitly. Registered loopback direct targets require the exact canonical endpoint, direct provider/location, running state and ready status (see linux-host.md). It does not trust a saved sandbox record's `status`. Only a running Space receives the read-only `doctor --effects none --only driver` probe, which must attest embedded Driver 0.38.0. The command environment removes inherited `CUA_*` overrides and sets only the configured home and disabled telemetry. The complete sequence has a 30-second deadline; version, info and doctor stdout have 128-byte, 256-KiB and 2-MiB limits. Private endpoints, raw reports and stderr are never returned.

Results distinguish `unconfigured`, `unavailable` and `observed`. `runtime_state` is `unknown`, `stopped`, `suspended` or `running`. A stopped Space can be an observed result while `runtime_ready` and `driver_attested` remain false. `runtime_ready=true` means only that Cua reported a running runtime and the version probe passed. These are sequential observations, not an atomic readiness guarantee. App/window existence, Linux boot/process identity, desktop access, account identity, action outcomes and coordinator lease availability remain separate capture checks.

Capture preparation uses this same diagnostic under the existing Space lease before opening an MCP client. A stopped runtime returns `runtime_stopped`, fails the capture and releases the lease without creating an MCP ownership record or cleanup uncertainty fence. After successful preflight, the existing MCP version, sandbox and app/process checks still run. A failure or change between those checks cannot be inferred away from the diagnostic's earlier result.

## Stopped and suspended runtime behavior

Saved sandbox status can become stale after a runtime stops; a fresh Cua query is
the authority for the current observation. A prior controlled check demonstrated
that the pinned QEMU runtime could not boot a fully stopped Space through the
CLI start operation. Resuming a suspended Space is a different supported path.
Disk-preserving boot recovery for a stopped Space remains an external runtime
limitation. Do not treat a CLI suggestion to delete or recreate a Space as product
recovery authorization. These are documented runtime limits, not a statement
about any Space's present state or availability.

The product does not automatically resume a Space or replay interrupted actions.

## Verification

Build and run only when `WORKFLOW_TEST_SPACE` names an operator-owned registered
test Space that is already stopped. The verifier checks that condition and never
stops a running guest to manufacture it. Keep the Space ID quoted in shell
commands and provide any required Cua home/CLI configuration through the local
verification environment:

```sh
export WORKFLOW_TEST_SPACE="<registered-space-id>"
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/workflow-space-check ./cmd/workflow
work/venv/bin/python scripts/verify_space_readiness.py
WORKFLOW_TEST_GO="$PWD/work/tools/go/bin/go" GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go test -race ./...
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go vet ./...
```

The verifier checks live status versus stored state, private-field filtering,
owner/target boundaries, API/MCP/CLI, repeated capture refusal without leaked
ownership, a missing Space, coordinator restart and browser/Go regression. It
leaves existing service state and shared processes unchanged, and does not
modify the configured VM's disk, firmware or runtime metadata. The stopped-
runtime check does not by itself verify a running guest; see
[linux-host.md](linux-host.md) for the separately documented running runtime
path. Neither check establishes disk-preserving recovery from a stopped VM.

Evidence: `outputs/space-readiness-checks.json`, `outputs/space-readiness-tests.json`, `outputs/space-readiness-browser.json`, and `outputs/linux-space-recovery-attempt.json`.
