# Toolify

Turn an agent-discovered task into a small, validated Go workflow that can run again without a model call on every execution.

Toolify uses **Cua** to interact with browsers, native applications and Android devices. It captures available application evidence, gives an external agent tools to author Go source, compares the resulting program against fresh UI outcomes, and runs the validated version with account permissions and execution limits.

**Status: experimental.** Controlled workflows work on macOS and Linux, with Android emulator and limited physical-device verification. Production authentication, Windows execution and broader application support remain unfinished. Start with owned test accounts and the controlled examples. See the [support matrix](docs/support.md) and [remaining requirements roadmap](docs/feature-requests/README.md).

## What it does

- Records actions, supported browser/network/native events and their provenance; keeps protected originals separate from redacted evidence.
- Coordinates persistent account environments, scoped permissions, user takeover, session recovery and cancellation.
- Builds agent-authored Go programs with typed inputs and outputs, immutable versions, fresh validation, promotion and rollback.
- Supports HTTP, application API/IPC, interactive Cua and hybrid execution within each adapter's documented limits.
- Exposes the same coordinator through a local operator console, HTTP API, CLI and stdio MCP.
- Exports completed traces through the pinned Cua Bench recorder.

Toolify owns the workflow and account lifecycle. Cua owns computer interaction. The agent authors source from evidence; there is no deterministic trace-to-code compiler or promise of universal app visibility.

Release preparation, packaging and upgrade/rollback instructions are in the [release runbook](docs/releases.md). No release is currently published; [release gates](docs/open-source-readiness.md) remain explicit.

## See an action become a workflow

![Controlled catalog example: a browser search is recorded, an agent inspects the trace and authors a Go broker request, then Toolify validates it against fresh observations.](docs/images/trace-to-go.svg)

This illustration uses the synthetic [catalog fixture](examples/catalog/server.py). A Cua-driven browser enters `blue` and selects **Search**; Toolify records actions and network evidence such as the fixture’s `GET /api/catalog?q=blue`. An external agent can inspect that evidence and author Go that calls the owner-configured `catalog.lookup` broker operation. The snippet is from the checked-in [broker workflow](examples/brokercatalog/workflow.go); the full source checks the response and returns structured results. Toolify then builds it and compares its output with fresh browser observations before it can be reused.

The picture is a condensed illustration, not a recording of a real account or a promise that a trace automatically generates code. The controlled regression and commands are in the walkthrough below.

## Build from source

Clone the repository and enter its checkout:

```sh
git clone https://github.com/HaniLabs/Toolify-sanitized-review.git
cd Toolify-sanitized-review
```

For development, install Go **1.27.3** (the pinned version in [.go-version](.go-version)), Python **3.12+** and a C compiler. The module's minimum Go version is 1.26. macOS builds use Apple's Command Line Tools for native process accounting. The basic build does not install Cua, launch a browser or connect to a device.

From the root of a Toolify checkout, run:

```sh
make build
make check
```

The binary is written to `work/bin/workflow`. If Go is not on your path, pass `GO=/absolute/path/to/go` to `make`. Hardware, GUI permissions and provider credentials are separate integration prerequisites; skipped tests do not certify those capabilities.

## Try the controlled browser workflow

The convenience bootstrap currently supports **macOS Apple Silicon**. It installs pinned Go/Python dependencies into a new directory; it does not install Chrome or grant desktop permissions. Python 3.12+, Google Chrome and Apple's Command Line Tools are required. The Go archive, Bench tracing source and Bench license are SHA-256 checked. Python package versions are pinned without artifact hashes.

The bootstrap refuses to reuse an existing output directory, including a prior
partial installation. This protects existing environments and binaries. The
example below uses a new directory under ignored `work/`, so it can also follow
the `make build` commands above. If that directory already exists, choose a
different new directory; do not delete or reuse an existing installation.

```sh
mkdir -p work
export TOOLIFY_BOOTSTRAP_DIR="$PWD/work/browser-bootstrap"
python3 -I scripts/bootstrap.py --check --work-dir "$TOOLIFY_BOOTSTRAP_DIR"
python3 -I scripts/bootstrap.py --work-dir "$TOOLIFY_BOOTSTRAP_DIR"
```

For an experimental wheel-only Python install with pinned artifact hashes, add
`--hash-locked` to both commands. This mode requires macOS 14 or newer on
arm64 with Python 3.12; the actual hash-locked installation has only been tested
on one macOS arm64 host with Python 3.12. It checks the complete set of exact
Python pins, requires the recorded wheel hashes, disallows source builds, and
runs `pip check`. A different wheel selected by pip fails closed if its hash is
not in the lock; use a reviewed lock update rather than bypassing the check.
The hashes were calculated from downloaded PyPI artifacts and do not independently
prove publisher identity or provenance. Without `--hash-locked`, the default
installation continues to use unhashed Python version pins.

Both modes create the venv and run pip in isolated Python mode without a pip download cache, ignore pip configuration files and
`PIP_*`/`PYTHON*` environment settings, and use pip's default package index.
They retain ordinary proxy and TLS environment settings. A custom pip mirror or
install target configured through pip will not be used by the bootstrap. The
`-I` in the commands above also prevents Python startup from importing a
user-provided `PYTHONPATH` before the bootstrap starts.

In each terminal below, first change to the root of the Toolify checkout (for
example, `cd /absolute/path/to/Toolify`). Use the same absolute
`TOOLIFY_BOOTSTRAP_DIR` in each terminal. If you chose another directory,
replace the example path in each terminal and the MCP configuration. In one
terminal, create a **new** private state directory and start an isolated
development service. The `mkdir` must succeed; if the state directory already
exists, choose a different new path in both commands and in the verifier command
below. Do not use an existing installation's state directory.

```sh
export TOOLIFY_BOOTSTRAP_DIR="$PWD/work/browser-bootstrap"
mkdir -m 700 "$TOOLIFY_BOOTSTRAP_DIR/catalog-demo-state" && "$TOOLIFY_BOOTSTRAP_DIR/bin/workflow" serve \
  --state "$TOOLIFY_BOOTSTRAP_DIR/catalog-demo-state" \
  --addr 127.0.0.1:17317 \
  --go "$TOOLIFY_BOOTSTRAP_DIR/tools/go/bin/go" \
  --cua "$TOOLIFY_BOOTSTRAP_DIR/venv/bin/cua-driver"
```

In a second terminal, start the owned catalog fixture:

```sh
export TOOLIFY_BOOTSTRAP_DIR="$PWD/work/browser-bootstrap"
"$TOOLIFY_BOOTSTRAP_DIR/venv/bin/python" examples/catalog/server.py
```

In a third terminal, discover, build and validate the example:

```sh
export TOOLIFY_BOOTSTRAP_DIR="$PWD/work/browser-bootstrap"
test -s "$TOOLIFY_BOOTSTRAP_DIR/catalog-demo-state/owner.token" && \
  WORKFLOW_URL=http://127.0.0.1:17317 \
  WORKFLOW_TOKEN="$(cat "$TOOLIFY_BOOTSTRAP_DIR/catalog-demo-state/owner.token")" \
  "$TOOLIFY_BOOTSTRAP_DIR/venv/bin/python" scripts/verify_fixture.py --broker --auth \
    --output "$TOOLIFY_BOOTSTRAP_DIR/catalog-demo-state/fixture-report.json"
```

The verifier uses a checked-in agent-authored example as a regression. For a new task, an external agent retrieves evidence and submits its own admitted source through `workflow.create`. Fixture accounts and sign-in buttons are synthetic; a passing fixture does not prove real provider authentication.

The report path above is for one run. Use a new state directory and report path
for a later run so that an earlier report is not overwritten.

To export the completed discovery capture with the same bootstrap, use its
Python environment and explicitly select its recorder directory. Replace the
example IDs with `account_id` and `discovery_run` from the fixture report, and
choose a new output path. The service must still be running.

```sh
export TOOLIFY_BOOTSTRAP_DIR="$PWD/work/browser-bootstrap"
"$TOOLIFY_BOOTSTRAP_DIR/venv/bin/python" integrations/bench_export.py \
  --bootstrap-dir "$TOOLIFY_BOOTSTRAP_DIR" \
  --account "fixture-account-id" --run "fixture-run-id" \
  --url http://127.0.0.1:17317 \
  --token-file "$TOOLIFY_BOOTSTRAP_DIR/catalog-demo-state/owner.token" \
  --output "$TOOLIFY_BOOTSTRAP_DIR/catalog-demo-state/bench-export"
```

The exporter checks the recorder's pinned SHA-256 before loading it. By default
it exports redacted event metadata; `--include-images` explicitly adds
unredacted screenshots and requires artifact permission. Keep the output
private. For the default bootstrap directory, `--bootstrap-dir` can be omitted.
The exporter accepts only an HTTP service on literal `127.0.0.1` with an explicit
port; it does not follow redirects or use ambient proxies for its token-bearing
requests. Choose a new output path whose immediate parent already exists and is
not a symlink. The exporter saves and verifies a private temporary trace, then
publishes it with an atomic no-replace rename. This requires macOS or Linux and
a filesystem supporting exclusive renames; unsupported hosts/filesystems fail
closed. Failed temporary output is removed, but a path-change error after the
rename can leave a published directory; inspect the output location before a
retry. These checks do not protect against
an untrusted same-user process modifying ancestor directories or the private
temporary stage.

The example service listens on `http://127.0.0.1:17317/` and the fixture uses
`127.0.0.1:7320`. If either process reports that its port is in use, stop and
resolve the conflict before running the verifier. The service creates its owner
token in the selected state directory; the verifier reads it without
printing it. Keep the token private and do not commit or paste it into an issue.
Stop the development service and fixture with Ctrl-C when finished. Do not start
a second service against the same state directory.

For Linux, see the [host setup](docs/linux-host.md), [browser configuration](docs/linux-browser.md) and [sandbox prerequisites](docs/linux-execution-sandbox.md). These guides describe configured test environments and are not a general fresh-host installation guide. A successful Linux build alone does not provision a desktop, Cua or delegated cgroups.

## API, CLI and MCP

All interfaces enforce the same account and operation permissions. With the
isolated example service above running, query its capabilities using its state
path and URL (unset any unrelated `WORKFLOW_TOKEN` first):

```sh
export TOOLIFY_BOOTSTRAP_DIR="$PWD/work/browser-bootstrap"
unset WORKFLOW_TOKEN
printf '%s' '{}' | "$TOOLIFY_BOOTSTRAP_DIR/bin/workflow" call --state "$TOOLIFY_BOOTSTRAP_DIR/catalog-demo-state" \
  --url http://127.0.0.1:17317 capabilities
```

A local MCP configuration for that same service looks like this; replace the
paths with your checkout and make sure the service is running:

```json
{
  "mcpServers": {
    "toolify": {
      "command": "/absolute/path/to/Toolify/work/browser-bootstrap/bin/workflow",
      "args": ["mcp", "--url", "http://127.0.0.1:17317", "--state", "/absolute/path/to/Toolify/work/browser-bootstrap/catalog-demo-state"]
    }
  }
}
```

This local configuration uses owner access. For an agent or application, issue a [scoped principal token](docs/managed-tokens.md) and grant only the required accounts/actions. Account permission changes can cancel active work and disable schedules; see [account permissions](docs/account-permissions.md).

The walkthrough above supports the selected bootstrap directory. Some older
diagnostic scripts and platform guides assume the default `work/venv` and
`work/tools/go` paths; an alternate bootstrap directory does not automatically
configure those scripts. Follow each guide's path requirements or use a fresh
checkout bootstrapped at the default `work/` location.

## Documentation and examples

- [Documentation index](docs/README.md): setup, accounts, evidence, workflows and platform guides.
- [Architecture](docs/architecture.md): module boundaries, lifecycle and trust boundaries.
- [API reference](docs/api.md) and [operator console](docs/console.md).
- [Example catalog](examples/README.md): what each example proves and how to validate it.
- [Contributing](CONTRIBUTING.md): development commands, test levels and pull requests.
- [Security policy](SECURITY.md): reporting and deployment boundaries.
- [Requirements and feature requests](docs/feature-requests/README.md).

The [status record](docs/status.md) retains milestone history. Later evidence supersedes earlier gaps. References to ignored `outputs/` files describe local verification artifacts; they are not missing source dependencies or published CI results.

## License

Toolify's original code is licensed under [MIT](LICENSE). See [third-party notices](THIRD_PARTY_NOTICES.md) and the [dependency record](docs/dependencies.md) for dependency licenses and runtime boundaries. Installed Cua Keyvault/Spaces components have their own terms; the project's MIT license does not relicense or grant redistribution rights for them.
