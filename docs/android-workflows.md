# Saved Android interactive Go workflows

Android environments can declare one read-only UI operation through `android_policy`. An agent inspects protected Cua evidence, authors ordinary Go, and submits it through `workflow.create`. The product builds and runs that source using the existing constrained Go runtime and an ephemeral operation broker. This is interactive Cua execution; it does not infer or expose a native application API.

## Policy and trust

The immutable environment policy names one operation and one string argument, exact reset/input/submit/result selectors, an output key echoing the argument, input/call limits, and an owner assertion that reset and submit do not change business state. Each selector requires an exact Android class plus a resource ID, content description or fixed label. Reset/submit are Buttons, input is an EditText, and the result is a TextView containing JSON. The four selectors must resolve uniquely to distinct enabled, non-password, on-screen nodes in the configured package. Input/result selectors cannot fix their variable text.

`max_input_bytes` is 1..1024 and `max_calls` is 1..4. Input is printable ASCII, with empty strings allowed after reset. The existing Cua typing path also bounds `%s` splitting to 16 chunks. Unicode, multiline text, password inputs, authentication and consequential operations are unsupported. This adapter deliberately refuses an unsupported contract instead of guessing how to edit an arbitrary app.

The policy hash binds environment ID, Android kind, package, configured USB serial/shared-device assurance and full policy. Remote environments additionally bind the SSH host UUID, host key pin and selected device mapping. A provisioned owned emulator additionally binds the imported APK digest, with signer/version metadata and installed-byte checks described in [APK provisioning](android-apps.md). Environments without that digest have no APK attestation. The owner must trust the installed app and the asserted business effects. A resource ID or accessibility label does not prove those effects.

Android battery `native_operations` and `android_policy` are mutually exclusive. Delegated accounts need the declared operation in `interactive_operations` and the relevant workflow grants. Raw discovery/validation additionally requires `evidence.artifact`; routine execution requires operation authority but not raw artifact access. The policy does not grant device-wide control to the Go process.

## Execution and verification

Each job reserves its own Cua capture. It launches the configured package once and executes this sequence:

1. Observe all four controls and reject ambiguity or aliasing.
2. Tap reset once and require a fresh empty input observation. Reject an already matching result after reset or before submit, so a retained old response cannot prove a new submission.
3. Tap that empty field; observe it empty and focused.
4. Type once, then require an exact fresh text match before submitting.
5. Tap submit once. Read at most five fresh snapshots for JSON with the exact argument echo; never resubmit on failure.
6. Require the complete Go output to equal the last operation result and an independent fresh UI result.

All actions retain protected native evidence and action references. The broker limits calls; the workflow process cannot bypass it with direct device access. An acknowledgement alone does not prove the requested result. Partial typing, unexpected UI, stale refs and wrong JSON fail execution. Cleanup errors remain errors, and uncertain device actions are never automatically replayed.

Creation requires a completed same-environment protected discovery outcome. Validation requires 2..20 distinct inputs with distinct completed captures started after version creation and separate from discovery. Expected JSON must equal the protected result, which must be the final observation, no more than 15 minutes old, with correct action/artifact, account, environment, serial and boot binding. Each comparison then runs Go in a new capture and checks a new outcome. USB and remote comparisons require the same device boot as their supplied observations; owned emulator captures may cold boot the configured AVD. Remote discovery additionally verifies the encrypted capture-start ownership binding; public session redaction is never accepted as proof. The HTTP API and Go API/MCP/CLI client allow a bounded 15-minute validation batch; each Go execution retains its own maximum 120-second limit and client cancellation still stops the batch. Large or slow batches may reach the batch deadline and must be investigated rather than blindly replayed. Promotion also rechecks account revision and completed cleanup for every comparison.

Jobs, schedules, cancellation, revocation, API, MCP and CLI use the existing product lifecycle. A canceled external-device command may require owner inspection and `capture.verify_cleanup` with `device_ready_assurance=true` before further work; this clears the cleanup fence only, not the historical action uncertainty.

## Controlled fixture and reproduction

`examples/android-catalog-fixture` is a native Android app with no network permission. Reset clears a query; Search filters static product data and displays JSON. `examples/androidcatalog/workflow.go` was authored after Cua observation of the app and calls `android.catalog.lookup`; it verifies the echo and computes the stock total from returned items. The regression harness reuses this source and is not a trace compiler.

```sh
work/android/venv/bin/python scripts/build_android_catalog_fixture.py
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/workflow-android-go ./cmd/workflow
work/android/venv/bin/python scripts/verify_android_workflows.py
WORKFLOW_TEST_GO="$PWD/work/tools/go/bin/go" GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go test -race ./...
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go vet ./...
```

The completed verifier used a real separately owned Cua Android emulator and an explicit test-only USB metadata proxy. Product attachment itself has no emulator fallback. It covered changed-input comparisons, a held-out query after service restart, scoped delegated execution, CLI/MCP, scheduling, capture reservation and cancellation/revocation. The JSON report records actual completion and cleanup; consult `outputs/android-go-checks.json`, not this description, for pass/fail status. Earlier incomplete attempts are retained in local verification outputs and are not counted as passing full runs.

Arbitrary physical app workflows, separate physical remote hosts, arbitrary app semantics and native authentication remain unverified. Controlled local SSH catalog validation is recorded below. Digest-pinned owned-AVD provisioning and app-data persistence now have separate controlled evidence in android-apps.md; the original catalog Go lifecycle verifier uses its separately owned emulator with synthetic USB metadata. The owned-emulator path is now independently verified below. The existing Settings battery application-api path is separate. These tests do not establish general Android application-operation discovery or satisfy the full project brief.

The verifier checks the cleanup fence, performs an owner observation and resolves cleanup through the public owner API. Only the complete report is counted as passing.

## Digest-pinned owned-emulator verification

`scripts/verify_android_owned_workflows.py` exercises the saved-Go path using product-owned emulators and the [APK import/provisioning](android-apps.md) API. Its private service has no USB adapter or ADB-host configuration. The verifier imports the signed catalog APK, creates an immutable digest-pinned environment and performs fresh protected Cua discovery before submitting the existing agent-authored Go source. It is a regression procedure, not automatic code generation.

```sh
work/android/venv/bin/python scripts/build_android_catalog_fixture.py
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/workflow-android-owned-go ./cmd/workflow
WORKFLOW_ANDROID_BINARY="$PWD/work/workflow-android-owned-go" \
  work/android/venv/bin/python scripts/verify_android_owned_workflows.py
```

The procedure uses separately owned cold boots for discovery and newly observed inputs. It then asks the product to validate Go in independently owned captures, verifies the reservation before a capture becomes actionable, and runs a held-out delegated query after coordinator restart. The final routine job has operation authority without raw artifact permission. Captures must retain the same installed APK digest while reporting distinct boot IDs, and close successfully before the verifier removes its own copied AVD.

Owner-driven discovery includes a settling period after startup and permits a bounded number of fresh read-only snapshots after a failed observation. The product's independent Go validation and routine job use the normal production lifecycle without that harness delay or any external emulator owner. Input and submission are never replayed by this verifier. Arbitrary applications, authentication, physical devices and remote hosts remain separate validation requirements.

The authoritative result is `outputs/android-owned-go-checks.json`, with browser regression in `outputs/android-owned-go-browser-regression.json`. The protected discovery inspected for this run is summarized in `outputs/android-owned-go-discovery.json`. Inspect the report's status and checks before treating the entire procedure as passed. Unit tests additionally reject old unpinned workflow policy hashes and absent or mismatching APK pins in capture identity, protected snapshot scope or environment configuration.

The owned-emulator run completed with distinct boot IDs, the same APK digest in every capture and successful removal of its copied AVD. The held-out delegated job returned the expected catalog result after restart without raw artifact access. This is interactive Cua execution; execution duration excludes emulator startup. Fresh browser/Go comparisons also passed.

Run the repository tests and platform verifiers against isolated, explicitly authorized fixtures. Private deployment observations are not included in this source snapshot.

## Local SSH remote-workflow verification

The remote workflow verifier uses test-owned SSH and emulator resources. Operator host and device configuration are not included in this source snapshot.

```sh
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/workflow-android-remote-go ./cmd/workflow
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/verify-android-remote-console ./scripts/verify_android_remote_console
WORKFLOW_ANDROID_BINARY="$PWD/work/workflow-android-remote-go" \
  work/android/venv/bin/python scripts/verify_android_remote_workflows.py
```

The verifier reuses previously agent-authored Go after fresh discovery. It checks protected admission, independent native comparisons, held-out delegated execution after restart without raw-artifact permission, CLI/MCP, scheduling, cancellation and revocation. It also drives the actual operator console with Cua to reset/type/submit and Continue the same remote task. The browser/Go regression runs after emulator cleanup to limit memory contention. The current pass/fail result is `outputs/android-remote-go-checks.json`; native and console screenshots are `outputs/android-remote-console-native.png` and `outputs/android-remote-console.png`.

Remote capture encrypts the original binding and workflow admission checks it against private ownership. Missing originals require fresh discovery; redaction remains enabled. Earlier incomplete runs are retained locally and are not counted as passing full workflow runs.

The completed local SSH run covered remote workflow comparisons, held-out delegated execution after restart, CLI/MCP, scheduling, cancellation and revocation with explicit owner recovery. Cleanup of the verifier-owned AVD was verified. The console screenshot records the visible controls; the separately captured full native screen verifies the empty-result case.

The full Go race suite and vet pass with protected-binding regression cases covering valid, missing, malformed, foreign session, foreign host and foreign environment. Public evidence is checked for session redaction.
