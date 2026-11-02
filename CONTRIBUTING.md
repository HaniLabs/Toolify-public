# Contributing to Toolify

Toolify is an experimental Go coordinator for Cua discovery and agent-authored workflows. Start with the [support matrix](docs/support.md), [architecture](docs/architecture.md), and [feature requests](docs/feature-requests/README.md). Discuss changes to accounts, effect approval, runtime authority or cross-platform contracts in an issue before a large implementation.

## Development setup

Install the Go version in `.go-version`, Python 3.12+ and a C compiler. On macOS, install Apple's Command Line Tools. Clone the repository and run:

```sh
make build
make check
```

The build writes only `work/bin/workflow`. Tests use temporary state; they do not require a personal browser profile or account credentials. Real compiler/sandbox tests run where their prerequisites are available. Linux cgroup/Bubblewrap tests require an explicitly provisioned environment and opt-in flags, described below.

Use `GO=/absolute/path/to/go` or `PYTHON=/absolute/path/to/python3` to select tools. If the bootstrap used the default `work/` location, reuse its local cache with:

```sh
GOMODCACHE="$PWD/work/go-mod-cache" make check GO="$PWD/work/tools/go/bin/go"
```

The macOS Apple Silicon browser bootstrap is optional. Use `python3 -I scripts/bootstrap.py --check --work-dir /absolute/path/to/new-output` to check prerequisites and the output path without writing files, then run the same command without `--check` to install. The [browser walkthrough](README.md#try-the-controlled-browser-workflow) uses `--work-dir` so it can coexist with an existing `work/`. The default `python3 -I scripts/bootstrap.py` requires `work/` not to exist. Existing or partially installed output is refused rather than overwritten; choose a new directory for another attempt. Some legacy diagnostic scripts assume default `work/venv` and `work/tools/go` paths and do not automatically use an alternate directory. GUI, Android, Spaces and Keyvault integrations have separate installation and permission requirements; the default development checks do not grant permissions or import credentials.

## Test levels

| Level | Command or guide | What it establishes |
|---|---|---|
| Repository hygiene | `make fmt-check repo-check test-python` | Go formatting, Python syntax, public entry-point links and bootstrap contracts |
| Go tests and static analysis | `make test vet` | Unit/contract/race checks and supported local compiler/sandbox checks |
| Linux kernel containment | [Linux sandbox guide](docs/linux-execution-sandbox.md) | Real Bubblewrap, namespace, cgroup and lifecycle checks when explicitly enabled |
| Browser discovery to Go | [README example](README.md#try-the-controlled-browser-workflow) | Actual Cua/fixture observation, independent validation and routine execution |
| Native/device/provider | The relevant [platform guide](docs/README.md) | Only the measured host, application, device and account behavior |

CI runs repository checks and Go tests on Linux and macOS. It does not supply personal credentials, a native GUI session, a physical phone or production provider approval. Read skipped-test output and the workflow summary. Do not turn configured, mocked, skipped or canceled checks into verified support claims.

The controlled Python fixture client accepts only an `http://127.0.0.1:<port>`
`WORKFLOW_URL`; it does not use proxies or follow redirects. When targeting a
test-owned service on a nondefault port, set both `WORKFLOW_URL` and its matching
`WORKFLOW_TOKEN`, as shown in the README. This restriction applies to the test
helper, not a statement of support for remote product deployments.

## Change conventions

- Keep Go code formatted with `make fmt`. Its Git-based file list covers tracked files; format new untracked Go files with `gofmt -w <path>` before staging them, then run `make fmt-check`. Use explicit errors and capability refusals for unsupported platforms.
- Preserve observed, inferred and independently verified evidence as distinct states.
- Keep account credentials and broad operation authority in the coordinator, outside saved Go programs.
- Reuse Cua controls and Bench recording. Do not add a second computer-use framework or a deterministic trace-to-Go compiler.
- Keep platform-specific implementations behind build tags and adapter interfaces. Include negative and lifecycle tests when changing authority, ownership or recovery.
- Agents author examples; compiled output alone is not validation. Changes to source, policy or prerequisites need fresh outcome verification before promotion.
- Use narrow, reviewable commits. Explain the concrete behavior change, validation and limitations in the PR. A documentation-only correction does not require a new hardware test.

## Evidence and private data

Never commit `.state/`, `work/`, `outputs/`, browser profiles, device data, credentials, tokens or raw private traces. Use generated test inputs. Publish only a sanitized summary with source commit, runtime versions, check results and remaining limitations. Images and arbitrary text can contain secrets even when metadata has been redacted.

When reproducing an issue, use a new test-owned state directory and environment. Preserve saved workflows, existing evidence and unrelated apps. Never run cleanup against another contributor's or a user's active state.

## Pull requests

1. Choose or open an issue with scope and acceptance criteria.
2. Add the smallest implementation and meaningful regression coverage.
3. Run the applicable checks and include the exact commands/results.
4. Update capability and user documentation when behavior changes.
5. Open a PR with known limitations and any external prerequisites still unverified.

Contributions are provided under the repository's MIT license. Retain existing copyright notices and include notices for any new dependency. Be respectful in reviews: explain the behavior and evidence behind a concern, avoid personal criticism, and keep discussion focused on the work. Maintainers may remove abusive or off-topic content.

See [SECURITY.md](SECURITY.md) for sensitive reports. Do not put exploit details or private evidence into an ordinary issue.

## Release preparation

Use [the release runbook](docs/releases.md) for source candidates and `make release-check` for isolated generated-state upgrade/rollback verification. These commands do not publish. Update `third_party/dependencies.json` and retained notices when changing Go dependencies; `make license-check` refuses unreviewed versions or license-byte changes.

For a headless check of a built coordinator, run
`python3 scripts/verify_source_install.py --binary "$PWD/work/bin/workflow" --go "$(command -v go)"`.
The script starts a separate loopback service with a fresh temporary state,
tests authenticated HTTP, CLI and MCP capability calls and stops its own process. It does not
start Cua, a browser or a saved-code workflow. Run it from an extracted source
archive after building to check that the packaged binary starts; see the
[release runbook](docs/releases.md). It does not certify fresh-machine Cua
provisioning or Linux sandbox support.
