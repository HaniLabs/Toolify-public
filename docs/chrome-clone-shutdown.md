# Owned Chrome clone cleanup

An owner-run read-only inventory observed retained Chromium code-sign clones. Its exact inventory, per-user directory path, disk-usage total and host-volume capacity are omitted because they describe one machine's private operational state. The reported aggregate was not unique physical allocation or recoverable space. Chromium uses copy-on-write cloning plus a hard link for the main executable; see its [clone manager implementation](https://chromium.googlesource.com/chromium/src/+/lkgr/chrome/browser/mac/code_sign_clone_manager.mm). Unique physical allocation was not measured. No old clones were deleted.

The original program applied its bounded graceful close only to named profiles. Disposable captures went directly to Cua `end_session`. A baseline capture left one additional clone after successful capture stop. The surrounding inventory and per-clone launch attribution were not sufficient to assign every retained clone to this program conclusively.

All program-owned browsers now attempt the existing graceful close before Cua cleanup. The adapter rechecks the exact kernel process identity and literal-loopback endpoint before sending the sole lifecycle command `Browser.close`. It waits up to two seconds for process exit; socket EOF or acknowledgement is not exit proof. Missing ownership, timeout and other failure retain the existing Cua cleanup fallback and an explicit shutdown receipt. No existing user browser is attached or closed, no Chrome feature is disabled, and no global clone scavenger is installed.

The public `profile_shutdown` field is retained for compatibility and now also describes disposable browser shutdown. `graceful_exit` reports browser process exit, not an unconditional claim that Chromium's asynchronous clone cleanup has finished. Abrupt coordinator/host death and forced fallback may still leave clones. This change prevents the reproduced normal-close leak; it is not universal crash cleanup.

## Verification

Build and run on a supported macOS host with the configured Cua Driver and catalog fixture:

```sh
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/workflow-clone-fix ./cmd/workflow
work/venv/bin/python scripts/verify_chrome_clone_shutdown.py
WORKFLOW_TEST_GO="$PWD/work/tools/go/bin/go" GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go test -race ./...
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go vet ./...
```

The verifier starts a private service, observes a newly created clone during both disposable and named-profile captures, requires graceful-exit receipts, and polls disappearance of those specific directories. It then runs actual Cua discovery, fresh Go validation comparisons and a routine broker job and checks that no new clone remains. Existing directories are preserved. The probe does not delete directories or measure reclaimed physical blocks.

Evidence: `outputs/chrome-clone-baseline.json`, `outputs/chrome-clone-inventory.json`, `outputs/chrome-clone-shutdown-checks.json`, `outputs/chrome-clone-go-regression.json`, `outputs/chrome-clone-tests.txt` and `outputs/chrome-clone-vet.txt`. The baseline accounts for one additional retained directory. Clearing existing clones requires a separate explicit cleanup decision, fresh live-use checks and before/after volume free-space measurements; summing `du` cannot predict savings. Historical inventory measurements are intentionally omitted.
