# Dependency and reuse record

This program is independent of the Cua checkout. It never imports that moving worktree.

| Component | Pin / use | License and boundary |
|---|---|---|
| Go | 1.27.3 macOS arm64 archive, SHA-256 checked by bootstrap | Go toolchain; ordinary compilation, no generated dependency downloads |
| golang.org/x/crypto/ssh | v0.58.0, go.sum; Go 1.26 minimum | [BSD-3-Clause notice](../third_party/golang-x-crypto-LICENSE); explicit-key SSH host inventory with pinned Ed25519 server identity; no remote ADB forwarding |
| golang.org/x/net/proxy | v0.61.0, go.sum; Go 1.26 minimum | BSD-3-Clause; context-aware explicit SOCKS5 routing for host HTTP reads; no ambient proxy lookup |
| Apple Foundation / OSLog | Host public OSLogStore framework through cgo/Objective-C, opt-in native log snapshots | macOS service only; local-store permission checked at runtime; no logging settings changed |
| Apple libproc / SDK | Host-provided `proc_pid_rusage` and Mach timebase via a small cgo service adapter | macOS only; Command Line Tools required; generated Go remains cgo-free; no unsupported-platform execution fallback |
| Cua Driver | PyPI 0.37.0, isolated Python environment | MIT Driver; direct MCP runtime owns all browser interaction |
| Cua Bench | Recorder source at 88b4b63fdf36b611bbc00c287840e821b649c193, SHA-256 checked before import | MIT component license downloaded beside source and SHA-256 checked; one recorder owner for completed export |
| gofrs/flock | v0.12.1, go.sum; x/sys v0.49.0 | BSD-3-Clause; OS-backed exclusive state-directory ownership |
| gorilla/websocket | v1.5.3, go.sum | BSD-2-Clause; CDP observation transport |
| Perfetto Trace Processor | v57.2 macOS arm64 binary, exact SHA-256 in `scripts/setup_perfetto.py`; Android image supplies device recorder | [Apache-2.0 project](https://github.com/google/perfetto/blob/main/LICENSE); optional local analysis of bounded protected device traces; no Cua environment modification |
| datasets / Pillow | requirements.lock | Upstream recorder's Python dependencies |

The default bootstrap pins Python package versions but not their artifacts.
The optional `--hash-locked` bootstrap uses
[`integrations/macos-arm64-python312/requirements.lock`](../integrations/macos-arm64-python312/requirements.lock)
for a wheel-only install on macOS 14+ arm64 with Python 3.12. Hashes were
computed from PyPI downloads on one macOS arm64 host with Python 3.12; a
fresh-environment installation and `pip check` passed on that same host, not
on every eligible macOS version. The lock records one selected wheel per
package and fails closed if pip selects a different artifact. Hashes protect
against later changes to those bytes; they do not independently establish
publisher provenance; they do not cover the host Python interpreter or its bundled pip. Updates to the default pins require regenerating and
validating the hash lock before this optional mode will run.

The reviewed source snapshot's Driver version was 0.38.0, but the available index did not offer that release. The actual installed 0.37.0 MCP contract was inspected and exercised. No experimental live-trace patch is required or described as released.

Cua profiles and Keyvault were evaluated before adding credential machinery. Driver's isolated_new and isolated_named are usable profile primitives; the program maps each environment to at most one account and forbids duplicate persistent profile names. Keyvault/site login belongs to the installed Cua app/daemon stack, with FSL-1.1-MIT component terms and no available standalone embedded vault. A separately pinned Cua Spaces daemon is now installed for the Linux adapter; live Keyvault use remains unverified. The program implements controlled fixture cookie handoff but does not claim Keyvault integration, saved-password delivery, or general production authentication transfer.

Backchannel at 52fc8fdf98b214b314fef58592f16ed9319fba0c was reviewed as an optional separate mitmproxy collector. Its response hook emits `ts`, request/response metadata and bounded bodies. Frida proximity matching requires explicit timestamp normalization and does not prove action causality. It is not currently a runtime dependency: first-party CDP exposes the required browser evidence without changing proxy routing or certificates. A later adapter can implement the Collector interface and keep Backchannel's own lifecycle separate.

Wiretrace at 6e01846c71aa25d10cb6f6008fabb5360a94332c was reviewed for request grouping/schema inference/dataflow. Its scalar matches and click-time windows are heuristic, and its shallow example redaction is insufficient. Preserve inferred status and pass recursively redacted events if integrating these modules. It is not the authoring runtime; external agents submit Go source to workflow.create.

The earlier synthetic bridge and research probes are prior feasibility evidence only. Current integration outputs identify real Cua/CDP runs against a controlled local fixture. OpenAdapt, Browser Use, Skyvern, OpenBrowser and Playwright are not production dependencies.

The operation-discovery extension implements bounded scalar matching directly against this program's redacted Go event model, retaining request/response/body references and same-run/process CDP timing. This applies lessons from the assessed Wiretrace approach without adding its Python runtime or code generator. See operation-discovery.md for the tested scope and exclusions.

The bearer credential adapter reuses the existing encrypted handoff store after the Keyvault assessment above. It is an explicit bounded owner-import path with fixed identity verification and host-broker delivery, not a replacement general vault, embedded Cua component or OAuth login client. See bearer-credentials.md for measured boundaries.

Owned-emulator APK provisioning uses owner-installed Android SDK build-tools 34.0.0 (`aapt2` and `apksigner`) for manifest/signature observations. The existing pinned Cua 0.9.1 ADB executor performs fixed install/identity commands; no additional interaction framework is introduced. SDK tools and Java remain local runtime prerequisites rather than bundled project artifacts. See android-apps.md.

An optional owned-emulator decoded-HTTP collector now uses mitmproxy 12.3.0 directly, with its own pinned environment (`integrations/network/requirements.lock`). It does not import Backchannel, alter Cua environments or enable macOS process capture. The adapter owns only a local explicit HTTP proxy and protected evidence; no trust certificate is installed. See http-capture.md for lifecycle, attribution and integration limits.

The official Cua Spaces 0.13.1 macOS release was assessed in a workspace-only copy for the Keyvault prerequisite. Its bundled, independently signature-verified CLI supports real daemon status; the separately pinned open-source CLI does not include Keyvault. The package remains an external installed-runtime option, not vendored source or a redistributed dependency. Product `keyvault.check` reads status only; no saved-password login is claimed. Exact checksums, consent result and reproduction are in keyvault-readiness.md.
