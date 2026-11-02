# Supported capabilities

Toolify is experimental. This matrix summarizes measured implementation scope. Repository/CI improvements do not expand runtime support. For exact candidate results, consult the relevant guide and CI run; older milestone paragraphs may be superseded by later entries.

| Environment | Demonstrated behavior | Important limits |
|---|---|---|
| macOS Apple Silicon | Browser discovery, persistent profiles, HTTP/interactive/hybrid Go, native accessibility, TextEdit reads and selected Apple Event operations | Native apps are shared state; general app account isolation, approved Keyvault delivery and production authentication are unfinished |
| Ubuntu arm64 | Actual native accessibility/D-Bus and browser workflows; HTTP, application API, interactive and hybrid execution with kernel containment receipts | Controlled apps/providers; temporary verification services rather than a persistent deployment; trusted background browser clicks unavailable in the tested Cua runtime |
| Android emulator | Owned persistent AVDs, app provisioning, UI/log/trace evidence, controlled interactive/application API/HTTP workflows | Authentication, broader app semantics, some input/provisioning shapes and network coverage remain incomplete |
| Local physical Android | physical Android device Settings battery UI and saved Go read, readiness diagnostics and exact device binding | Limited device/app coverage; shared-device account isolation and hot-unplug recovery are not established |
| Remote Android | Authenticated restricted SSH lifecycle and saved workflows through loopback SSH to a test emulator | Separate physical host and WAN failure validation remain pending |
| Windows | Unsupported product runtime | Requires browser/native ownership, containment, collectors and actual Windows validation |

## Execution and authentication

Linux saved Go uses Bubblewrap, namespaces, seccomp, private operation brokers and required delegated cgroups. macOS uses Seatbelt, broker restrictions, CPU limits and sampled memory checks. These are different guarantees; shared browsers/apps/helpers are not universally contained or charged to a saved execution.

Controlled browser-cookie and owner-imported bearer handoffs verify configured identities and exercise expiry/recovery. They do not prove production OAuth, Keyvault password delivery, MFA/passkey handling or Android/native authentication. The latest real Keyvault attempt ended uncertain and cannot be resumed as a live approval.

The four execution modes exist within their selected operation contracts. This does not mean every mode works for every application or host. General consequential operations remain unavailable beyond the documented controlled approval/reconciliation path.

The opt-in input-bound composite JSON page policy currently requires direct Cua
on macOS; it refuses the Spaces browser runtime. Its controlled fixture was
exercised on macOS Apple Silicon. The Ubuntu browser-workflow row above does not
establish Linux support for this policy. See [interactive runtime](interactive-runtime.md#input-bound-composite-json-pages).

## Validation levels

Repository checks and Go tests run without a Cua desktop or production accounts. Some Go tests use a real local compiler and supported sandbox; Linux kernel tests need additional explicit provisioning. Cua/GUI/device/provider verification is separate and must record actual environment and outcome evidence. A skipped or mocked test is not platform certification.

Controlled fixture examples use generated data. Other examples target third-party providers, including Best Buy, CNN and Open-Meteo; they require independent configuration and fresh validation, and their guides describe provider-specific limits. Private local `outputs/` reports are intentionally excluded from Git; the guides retain commands and measured limitations. The [roadmap](feature-requests/README.md) lists remaining acceptance criteria.

## Setup guides

- [macOS browser bootstrap](../README.md#try-the-controlled-browser-workflow)
- [Linux host](linux-host.md), [browser](linux-browser.md), [hybrid](linux-hybrid.md) and [sandbox](linux-execution-sandbox.md)
- [macOS native](macos-native.md) and [native workflow](macos-workflows.md)
- [Android local](android-local.md), [USB](android-usb.md) and [remote capture](android-remote-capture.md)
