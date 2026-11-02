# Owned Android HTTP proxy preference

An immutable `android-emulator` environment can select `android_http_proxy: {"kind":"http","address":"10.0.2.2:8080"}` or `{"kind":"direct"}`. The setting applies only to the coordinator-owned AVD. USB, remote hosts and other environment kinds are refused. An absent field preserves the existing unmanaged behavior; it makes no claim that an externally modified AVD has no proxy.

The current adapter accepts a canonical literal unicast IPv4 address and port. Proxy URLs, DNS names, credentials, PAC scripts, bypass lists and IPv6 are not admitted. Addresses use the device's network namespace; `10.0.2.2` reaches the emulator host loopback in the measured Android emulator. This does not configure the Mac, Cua browser, Go HTTP broker or shared physical phone.

Cua still owns device interaction and lifecycle. After the owned emulator boots, the fixed configuration adapter writes Android's `http_proxy` global setting and waits for its canonical host/port/exclusion/PAC fields to converge. Each device action samples those settings again; drift invalidates snapshot refs and refuses the operation before Cua input. Readiness checks and installed APK checks remain in force. The selected route is included in capture and snapshot scope, and in the interactive workflow policy hash. Protected outcome admission requires matching route bindings; an outcome from a different or unspecified route cannot validate the workflow.

The adapter uses the Android 14 [ProxyTracker implementation](https://android.googlesource.com/platform/packages/modules/Connectivity/+/refs/tags/android-14.0.0_r1/service/src/com/android/server/connectivity/ProxyTracker.java) and its [settings constants](https://android.googlesource.com/platform/packages/modules/Connectivity/+/refs/tags/android-14.0.0_r1/framework/src/android/net/ConnectivitySettingsManager.java). Android describes this setting as an application proxy preference: applications can ignore it. It is not a VPN, firewall, request-level route attestation or system-wide traffic containment. Direct mode clears the global preference; it does not override an application's own networking implementation. Startup traffic precedes the capture's publication, setting observations are not atomic with requests, and a readback does not prove a particular request took that route.

## Verification

The dedicated fixture uses Android's default `HttpURLConnection` proxy selection to GET a controlled read-only catalog. Its activity has the same reset/query/submit/JSON contract as the already agent-authored catalog workflow, so the verifier submits that Go source only after fresh network-app UI discovery. The host origin listens only on loopback port 7345. The test proxy accepts only the exact fixture origin/path and adds a private fixture header; it is not a general-purpose proxy or TLS interception service.

```sh
work/android/venv/bin/python scripts/build_android_network_fixture.py
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/workflow-android-proxy ./cmd/workflow
work/android/venv/bin/python scripts/verify_android_proxy.py
```

The verifier checks actual proxy and origin observations, an explicit proxy error without direct fallback in this fixture, setting drift refusal, cold-boot persistence, fresh UI/Go comparison, coordinator restart, a held-out saved job, an independently direct AVD, and browser/Go regression. Product proxy enforcement is not inferred from the fixture's behavior: other apps may bypass the setting. No CA is installed and HTTPS tunneling, encrypted traffic capture, external providers, proxy authentication and VPN routes are not validated by this test.

The final controlled verifier passed all eleven checks across seven distinct proxied cold boots and one direct boot, with zero snapshot retries. Both independent UI cases and their fresh Go executions reached the fixture origin through the proxy; the held-out restarted job also did so. The outage request reached the proxy but never the origin. The direct probe reached the origin without a proxy observation. All ten product captures, including the two browser regression captures, completed; the verifier removed only its own AVD copies after checking cleanup.

The first live attempt correctly refused workflow creation from an observation followed by outage/drift actions. The verifier was corrected to collect a separate final discovery observation; the product's protected-outcome rule was retained. The failed attempt remains in `outputs/android-proxy-stale-discovery-failure.json`. The passing runtime report is `outputs/android-proxy-checks.json`, with three browser/Go comparisons in `outputs/android-proxy-browser-regression.json`.

All 63 Android Python helper tests passed. Configuration and authority contract tests cover rejected settings, USB refusal, changed routing, missing/mismatched protected bindings, setting drift and invalidated input references.

The full Go race suite and `go vet ./...` passed after the runtime verification. These checks establish the controlled scope above; the complete project brief remains unfinished.

A first deployment smoke check found that the proxy address schema contained a Go helper function rather than its returned schema, breaking MCP `tools/list` serialization while the API remained available. The field now calls that helper, and a regression test serializes the complete tool catalog and checks the proxy address type. The final release is admitted only after the real MCP schema check passes.
