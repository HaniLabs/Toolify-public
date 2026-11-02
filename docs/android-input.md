# Android text, keys and scrolling

The Android capture/task interface now exposes `android_type`, `android_key` and `android_scroll` through the existing API, MCP, CLI and paused-owner console. They reuse pinned Cua Sandbox 0.9.1 `Mobile` controls. The same `Device` implementation is used by the owned emulator and experimental USB adapter; physical USB hardware remains unverified.

## Operation contract

Every operation requires an observed `snapshot_id` and `ref` from the configured application's current `android_snapshot`:

```json
{"tool":"android_type","arguments":{"snapshot_id":"OBSERVED_SNAPSHOT","ref":"OBSERVED_EDIT_TEXT","text":"Text to type"}}
```

Typing uses the field's current caret or selection. It may insert in the middle or replace selected text; it does not explicitly clear or replace the whole field, verify sign-in or retrieve a credential. The accessibility snapshot does not establish caret or selection position, so always verify the resulting text. The observed target must be a focused, enabled `android.widget.EditText` whose XML reports `password=false`. This is an accessibility attribute, not reliable classification of every possible secret field. All supplied text is protected regardless of the attribute. The pinned Android input path accepts 1–1024 printable ASCII characters, without newlines or general Unicode support. Unsupported input is refused before dispatch.

Cua's pinned `type_text` implementation surrounds its argument with shell quotes and converts spaces to `%s`. The adapter escapes apostrophes before handing the string to Cua. Android also decodes literal `%s` as a space, so the adapter separates that pair across Cua calls while retaining actual spaces. At most 16 calls are admitted in one type action. Partial delivery is possible; failures never trigger automatic retry or replacement.

`android_key` takes `key: "enter"` or `key: "backspace"` on the same kind of focused field. Each call delivers one key through Cua. Other hardware/system keys are not exposed. `android_scroll` takes `direction: "up"` or `"down"` on an observed scrollable container; directions describe movement through content. It uses one 400 ms Cua swipe within the middle 60% of that container. Arbitrary coordinates, off-screen bounds and very small containers are refused.

Before each of these operations, the helper takes a new UI/PNG observation and requires exactly one target with unchanged package, resource ID, class, bounds, focus, enabled/password/scrollable attributes, text and content description. An app/focus/target change refuses dispatch. Snapshot refs are invalidated after attempted delivery. This check reduces stale-target errors but is not an atomic UI lock; external users or applications can change focus after observation. Delivery is not outcome verification. Observe again before another mutation or task completion.

If the selected Android keyboard appears alongside the app in the UI dump, the adapter reads the configured input-method package and excludes only that keyboard from app-availability checks. Keyboard nodes receive no actionable refs. Other foreign windows, including Android system dialogs, remain diagnostic-only. The configured app must still be present. The input method itself remains a device-owner trust decision.

## Evidence and authority

Typed arguments are stored in a separate encrypted `android.input` artifact before dispatch. Ordinary `action.start` metadata replaces text with `[protected]` and links the input event; no plaintext text or standalone text hash is added to the public journal. The protected JSON contains `arguments` and a random private `nonce`, so the storage layer's public artifact digest cannot be used as a direct dictionary oracle for low-entropy input. Explicit account-scoped `evidence.artifact` permission is required to retrieve the original. Existing retention/deletion and encrypted storage apply. UI and screenshot artifacts can themselves contain typed values and remain protected.

The action result retains the preflight UI/PNG as evidence and labels it `preflight_observation: true`. It is not an after-action outcome. A later explicit `android_snapshot` is still required for native task completion. The helper also refuses nonzero Cua input-command status instead of silently treating it as successful delivery.

Agent actions use existing capture/task grants and action budgets. During takeover, only the owner can use these controls. The console offers text entry, Enter/Backspace and scrolling for observed eligible targets, and refreshes the screen after each action. It does not expose arbitrary shell commands, app installation, system-dialog controls, Android authentication or new saved Go operations.

## Controlled native verification

`examples/android-input-fixture` is a small native Activity with a text field, explicit echo/clear controls and 30 scrollable rows. It has no network permissions, credentials or production transactions. The build script uses the workspace's Android 34 platform and Build Tools 34.0.0, and creates a development-only signing key under ignored `work/`. The APK is installed only into a disposable copy of the verifier emulator, not into the retained seed or a physical phone.

```sh
# If the pinned build-tools package is not already installed:
JAVA_HOME="$PWD/work/android/java/jdk-21.0.12.1+1/Contents/Home" \
  work/android/sdk/cmdline-tools/latest/bin/sdkmanager \
  --sdk_root="$PWD/work/android/sdk" 'build-tools;34.0.0'
work/android/venv/bin/python scripts/build_android_input_fixture.py
work/android/venv/bin/python -m unittest integrations.android.test_bridge integrations.android.test_input integrations.android.test_attached_bridge -v
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/workflow-android-usb ./cmd/workflow
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/verify-android-input-console ./scripts/verify_android_input_console
work/android/venv/bin/python scripts/verify_android_input.py
```

The live verifier first exercises Cua text input through the original owned transport, then uses the production USB product path through explicitly synthetic USB inventory metadata around that same real emulator. It checks literal apostrophes/shell punctuation/%s, input artifact authorization, stale refs, Backspace/Enter outcomes, scrolling and protected task completion. A separate Cua browser drives the paused-owner console's text controls and Continue. This is real native-app/control evidence with synthetic USB metadata; it does not establish physical-device operation or generic app compatibility.

Results: `outputs/android-input-checks.json`, `outputs/android-input-console.png`, `outputs/android-input-helper-tests.txt`, `outputs/android-input-go-tests.txt` and `outputs/android-input-vet.txt`. Read the current status and checks rather than treating the verifier's existence as proof. The separate USB/battery and Cua/browser/Go verifier remains `scripts/verify_android_usb.py`.

The first input-runtime attempt failed before app interaction because the emulator's disk-space check refused startup. Its report is retained in `outputs/android-input-disk-failure.json`. Only regenerable Go build caches from idle verification service roots were cleared under their state locks; before/after free-space observations and paths are in `outputs/android-input-cache-reclaim.json`. Source, executables, state, evidence and reports were retained. The failed copied AVD was removed only after a separate host-quiescence proof (`outputs/android-input-failed-fixture-cleanup.json`). Chrome signing clones were not deleted.

Cold-boot fixture preparation is separate from production attachment. For this APK test only, the disposable emulator has window/transition/animator scales set to zero and read back, then uses a bounded non-streaming APK install. The fixture may press only an actually observed ANR Wait button, at most twice before product admission, and records those interventions. A missing UI dump permits one additional read-only preparation attempt; no input action is replayed. Earlier startup/System UI and ADB-timeout failures remain in the saved reports.

A subsequent real run verified literal text and key outcomes but stopped at row 24: the visible keyboard reduced the scroll container from 1,240 to 431 pixels, and the original 12-swipe test bound was insufficient. The verifier now allows at most 24 individually observed swipes and still requires an actual actionable row 30 plus protected task outcome evidence. `outputs/android-input-scroll-limit-failure.json` preserves that failed attempt.

Another retained attempt acknowledged both Cua text chunks but the fresh UI contained only the second chunk (`outputs/android-input-literal-failure.json`). The task was not accepted and no text was replayed. This is evidence that zero command status does not prove complete text delivery. That emulator also recorded background-service ANRs; their causal role is unproven. The input APK fixture now uses a disposable 720×1280 display at density 280, preserving the prior logical display proportions while reducing software-rendering load. The retained seed and production display settings are unchanged.

Helper tests also cover partial-chunk failure without replay and suppression of exception text containing a private input command. The pinned owned ADB transport can include full shell arguments in timeout exceptions; the Cua input wrapper replaces those with a generic outcome-unverified error before journaling. Cancellation still propagates.

On October 22, the reduced-display fixture passed all eight checks: original owned-transport typing, literal text/protected input, stale-reference refusal, Backspace/Enter, 19 observed swipes to row 30 with protected task completion, Cua-driven console typing/Enter/Continue with a fresh native result, external-device retention on detach, and owner teardown/removal of the disposable copy. No ANR Wait intervention was needed on this run. The keyboard was visible in screenshots but absent from the app-only native XML, so selected-IME XML exclusion is covered by helper tests rather than claimed as exercised by this live run. All 21 helper tests and the full Go race/vet suite passed.

The shared-device regression also passed all 14 product checks after the input changes, including fresh battery/Go validation, CLI/MCP retrieval, coordinator-crash fencing, owner-assisted cleanup and preserved device use. Its real Cua/browser/Go broker regression passed three fresh input comparisons (`outputs/android-usb-checks.json` and `outputs/android-usb-browser-regression.json`). This regression uses the standard Settings fixture without the input APK display/animation changes.
