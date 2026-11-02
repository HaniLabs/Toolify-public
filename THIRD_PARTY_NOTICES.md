# Third-party notices

Toolify original code is MIT-licensed. The following Go modules are linked into the coordinator; their original license notices are retained here. Dependencies are resolved through `go.mod` and `go.sum`, not vendored from a moving checkout.

| Module | Version | License notice |
|---|---|---|
| `github.com/gofrs/flock` | `v0.12.1` | [BSD-3-Clause](third_party/gofrs-flock-LICENSE) |
| `github.com/gorilla/websocket` | `v1.5.3` | [BSD-2-Clause](third_party/gorilla-websocket-LICENSE) |
| `golang.org/x/crypto` | `v0.58.0` | [BSD-3-Clause](third_party/golang-x-crypto-LICENSE) |
| `golang.org/x/net` | `v0.61.0` | [BSD-3-Clause](third_party/golang-x-net-LICENSE) |
| `golang.org/x/sys` | `v0.49.0` | [BSD-3-Clause](third_party/golang-x-sys-LICENSE) |

The machine-readable [dependency inventory](third_party/dependencies.json) records exact reviewed versions and notice hashes. `make license-check` verifies declared and linked modules against this inventory and compares retained notices with the downloaded module cache. Dependency updates require a new terms/notice review before passing this check. This checks consistency, not ownership or legal clearance.

## External runtimes and downloaded tools

Cua Driver, Cua Bench, Cua Spaces/Keyvault, Python packages, Android SDK/emulators, Perfetto, Chrome and host OS frameworks are separate components with their own terms. Bootstrap downloads and private runtime installations are not included in this source distribution. See the [dependency record](docs/dependencies.md) and the pinned requirements files under `integrations/`.

The Cua Keyvault component was assessed under FSL-1.1-MIT terms and expects an installed Cua app/daemon. Toolify does not embed or redistribute it. MIT licensing for Toolify does not grant rights to relicense or distribute that component. Review exact versions and applicable terms before preparing binary bundles or installers.

When distributing a coordinator binary, include Toolify LICENSE and these linked dependency notices. When adding a dependency or bundling an external runtime, review and retain the corresponding license and notices before release.
