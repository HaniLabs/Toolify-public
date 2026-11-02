# APK provisioning and persistent owned Android apps

The owner can import a local signed base APK and bind a new `android-emulator` environment to its exact SHA-256. At capture startup the program installs it only when the package is absent and no prior provisioning intent exists. A matching installed APK is retained with its app data. A different APK, split installation, unexpected Android user, or missing app after prior provisioning fails admission. The product does not silently update, reinstall, uninstall, clear data, grant runtime permissions or install anything on a USB device.

This closes the product setup gap between an arbitrary `android_package` configuration and an app actually present in its private AVD. Cua Sandbox 0.9.1 still owns emulator creation, lifetime and UI interaction. Its public image APK layer uses replacement installation and logs failure without enforcing the required outcome; this adapter instead uses its bound ADB executor for the one fixed initial install and verifies installed bytes. There is no public shell command interface.

## Import and configuration

The service needs its measured macOS arm64 Android runtime configured, with the pinned Python bridge and SDK build-tools 34.0.0. After the Android bootstrap, install these owner-selected SDK components if missing:

```sh
JAVA_HOME="$PWD/work/android/java/jdk-21.0.12.1+1/Contents/Home" \
  work/android/sdk/cmdline-tools/latest/bin/sdkmanager \
  --sdk_root="$PWD/work/android/sdk" 'build-tools;34.0.0' 'platforms;android-34'
```

The owner calls `android.app.import` through API, MCP (`android_app_import`) or generic CLI:

```json
{
  "source_path": "/absolute/local/application.apk",
  "sha256": "<64 lowercase hexadecimal characters>",
  "package": "org.example.application"
}
```

The source must be a local regular file of 1 byte through 256 MiB. The service opens it without following a final symlink or blocking on a raced FIFO, checks the opened identity, copies into a private temporary snapshot and matches the supplied digest. It then inspects that snapshot using pinned `aapt2 dump badging` and `apksigner verify --print-certs`, checking the expected manifest package and recording version code and signer certificate digests. An absent manifest version code is represented as zero. Signature verification identifies signing certificates; it does not establish publisher trust, app safety or compatibility with this emulator. See the Android [apksigner documentation](https://developer.android.com/tools/apksigner).

The result contains `sha256`, `package`, `version_code`, `signer_sha256`, `size_bytes` and inspection-tool provenance. APKs are private executable assets under `<service-state>/android-apps/<digest>.apk`, with metadata committed last. They are not raw-evidence artifacts or encrypted credential storage. The API does not return APK bytes or allow delegated import. Repeating a successful import of the same bytes is safe. Import never starts or changes a device. URLs, app bundles and multi-APK install sets are unsupported.

Create a new immutable environment:

```json
{
  "id": "application-a",
  "kind": "android-emulator",
  "android_package": "org.example.application",
  "android_apk_sha256": "<digest returned by android.app.import>"
}
```

Map one account to that environment as usual. A second account uses another environment and AVD. Imported executable bytes may be shared, while application data remains in the individual AVD. Environments without `android_apk_sha256` retain the existing preinstalled-package behavior and do not gain APK attestation.

An `android_policy` can additionally declare the existing read-only interactive Go operation. Its policy hash includes the nonempty APK digest. Protected discovery, action scope and workflow validation bind to that same digest. Old policies without an APK digest keep their existing hash. The digest is a prerequisite identity check; it does not infer business semantics or authorize writes.

## Startup, checks and recovery

Startup verifies the stored APK bytes before boot, then uses Package Manager for Android user 0 to locate exactly one base APK in `/data/app`. The installed file's SHA-256 must match the immutable environment. Every public device action checks this identity again, alongside the existing boot guard. Identity failures invalidate outstanding UI refs. These are sequential observations, not an atomic lock against concurrent app replacement. Data, downloaded code and remote application behavior are not attested by the base APK digest.

Before the one initial install, the adapter writes and synchronizes an `apk-provision.json` intent. It invokes the fixed bound SDK command `install --no-streaming` once, requires successful delivery and verifies installed bytes. It then durably records the observed installation. It never submits an install merely because a previous response was lost. On a later startup an exact installed digest can reconcile the earlier intent; an absent or mismatching installation remains refused. The intent survives capture/service restart and does not authorize a replacement. There is no in-place reset/reprovision API yet: an owner who wants a different clean installation creates a new environment, retaining the previous state for inspection. A provisioning failure retains a small private diagnostic beside the marker. Existing capture cleanup fencing still applies independently.

The installed application's own permissions, ABI/API requirements, authentication and network behavior remain its responsibility. This implementation does not grant permissions or solve account login. Successful installation does not establish an authenticated account. APK repository quotas, deletion/retirement, controlled upgrades, split packages, USB provisioning and remote provisioning remain work.

## Reproduce and evidence

`examples/android-persistence-fixture` is a local-only app with no network permission. Through Cua, the verifier writes a note into the app's private preferences, closes the capture, restarts the service, cold-boots the same AVD and reads the retained value. It then installs the same APK into a different account's AVD and requires the initial empty state. Private test AVDs are copied from a clean verification seed and use a reduced 720×1280 display; this is a controlled fixture condition, not a new product display setting.

```sh
work/android/venv/bin/python scripts/build_android_persistence_fixture.py
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/workflow-android-apk ./cmd/workflow
work/android/venv/bin/python scripts/verify_android_apps.py
work/android/venv/bin/python -m unittest integrations.android.test_apk -v
WORKFLOW_TEST_GO="$PWD/work/tools/go/bin/go" GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go test -race ./...
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go vet ./...
```

The current runtime result is in `outputs/android-app-checks.json`; inspect its status. The first failed startup, including successful cleanup, is retained in `outputs/android-app-first-start-failure.json`. The diagnosed path-parser omission was Android's generated `~~` directory names; the adapter now accepts that bounded Package Manager path form. The verifier also checks owner-only import, digest/package rejection, idempotent import, immutable emulator-only configuration, protected UI evidence, action-scope identity, cleanup and browser/Go regression. Physical-phone UI/workflows and production app compatibility remain independently unverified.

A subsequent run verified persistence before a UI-dump timeout prevented the second-account observation. It is preserved in `outputs/android-app-snapshot-timeout-failure.json`, with all captures cleanly closed. The verifier permits at most three fresh read-only observations after a failed snapshot, records retries, and never replays an input or install. A concurrent helper-suite run hit its existing three-second subprocess startup deadline; `outputs/android-app-helper-contention-failure.txt` retains that failure. The idle rerun passed all 34 helper/protocol tests without changing those deadlines.

The final complete run passed all 12 checks, including the separate account AVD observation, CLI/MCP import, three fresh browser/Go comparisons and joined cleanup/removal of both test AVD copies. It used the final candidate binary recorded in the report. All 34 Python helper/protocol tests, the full Go race suite and vet passed. The additional final-binary interface verifier passed four checks, recorded in `outputs/android-app-interface-checks.json`.
