# Read-only host readiness

The owner can call `host.check` through `/v1/call`, MCP `host_check`, or the existing CLI:

```sh
printf '{}' | work/workflow call host.check
```

The operation takes no arguments. It executes the service-configured Cua binary with exactly `--version`, followed on macOS by `permissions status --json` when the version matches the pinned 0.37.0 contract. Each command has a four-second timeout, an overall eight-second context, a 16 KiB output limit and bounded pipe draining. On macOS, timeout/cancellation stops the owned command process group, including the pinned Python wrapper's native child. Raw command errors, local binary paths and permission-source process metadata are not returned. Probe failures become explicit unavailable/unknown states rather than successful readiness.

This check does not start a Driver runtime, launch an app, request permissions, inspect a window or enable an adapter. It is owner-only and excluded from delegated account grants. Reports include the check time, OS/architecture, Driver compatibility, and app-daemon permission states. `null` permission values mean unknown; they do not mean denied. Missing grants are distinct from unknown state. Non-macOS permission checking is explicitly unsupported.

Only permission results attributed to `driver-daemon`, with both Accessibility and Screen Recording booleans and no direct/embedded attribution, are admitted. Host-attributed and incomplete responses stay unknown. `capture_verified` is always false: this read-only operation does not run Cua's prompt-capable direct screen capture probe. The native desktop product adapter is enabled only by an explicit absolute server --native-socket configuration on macOS; its flag is configuration availability, not live capture proof. Native admission separately checks the configured socket. The browser adapter uses `mcp --direct`; the app daemon's grants do not transfer to that invoking host.

## Enabling local desktop prerequisites

The Cua Driver application and its platform permissions must be configured by the operator. Local permission status and user-specific setup details are not included in this source snapshot.

The supported command launches the app under its own macOS identity:

```sh
work/cua-driver-app-bin/cua-driver permissions grant
```

The owner must approve the visible CuaDriver requests in System Settings under Accessibility and Screen & System Audio Recording, including any local password/Touch ID or direct-capture confirmation. Installation and a listening daemon do not establish that those approvals were granted. Recheck with `host.check` and the explicit Cua grant-flow result before attempting native interaction. A VM/remote Space is another route; its own Driver permissions and actual interaction still need verification.

## Verification

With the controlled catalog fixture on port 7320:

```sh
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/workflow-host-check ./cmd/workflow
work/venv/bin/python scripts/verify_host_check.py
```

The verifier uses a private service, exercises API/MCP/CLI, refuses a delegated caller and a prompt argument, and then runs the actual Cua capture / fresh-input Go broker regression. `outputs/host-check-interfaces.json` contains the observed readiness states and interface results; `outputs/host-check-browser-regression.json` contains the browser/Go evidence. Unit tests exercise unknown/misattributed/incomplete responses, version mismatch, missing executables, cancellation of a real wrapper/child pair, output-limit bypass prevention and the exact read-only command list. Live native interaction remains conditional on actual grants and adapter implementation.

A later explicit grant-flow and live native verification succeeded; see [macos-native.md](macos-native.md). Its screenshot evidence is separate from this read-only diagnostic. The internal adapter is verified against a controlled AppKit fixture; internal owner recovery now has a real crash/reattachment check (macos-native-recovery.md); public macOS environments and recovery routing are now implemented (macos-capture.md); native tasks, saved workflows and authentication remain pending.
