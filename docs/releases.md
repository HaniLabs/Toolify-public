# Release policy and runbook

Toolify remains private and experimental. Preparation does not authorize changing visibility, creating a release tag or publishing a GitHub release. There is no stable release or production support commitment.

## Version and distribution policy

Use `0.MINOR.PATCH-alpha.N`, `-beta.N` or `-rc.N` for an explicitly approved experimental candidate. The first planned series is `0.1.0-alpha.N`; `0.1.0-alpha.1` in CI is a rehearsal label, not a published version. Advance the patch for compatible fixes and the minor for breaking API/state changes. Record breaking changes, baseline compatibility and migration/rollback instructions before approving them. A later `1.0.0` requires explicit support and compatibility commitments.

The initial release format is **source only**. No Cua, Chrome, Android SDK, Python environment, Go toolchain, credentials or application state is bundled. Source archives retain Toolify's license, third-party notices, dependency pins, examples and support limitations. Build locally with the pinned Go toolchain and platform prerequisites in the README. macOS Apple Silicon and Ubuntu arm64 have the measured runtime slices in [support.md](support.md); Linux amd64/macOS Intel CI does not extend those claims to complete product support. Windows remains unsupported.

## License and future commercial options

All Toolify source code and examples in this candidate are licensed under the existing [MIT license](../LICENSE), subject to the applicable terms for third-party components described in [third-party notices](../THIRD_PARTY_NOTICES.md). The existing [contribution terms](../CONTRIBUTING.md) remain in effect. This scope does not create a proprietary Toolify edition or adopt additional contribution or commercial terms.

The MIT license permits commercial use, including selling copies, for recipients as well as the owner. It does not reserve exclusive commercialization rights to Toolify's owner. See the [MIT text](https://opensource.org/license/mit).

A separately licensed product, paid hosting/support offer, or other future commercial arrangement is optional and outside this candidate's scope. Any such offering would require separately reviewed component boundaries, ownership rights, compatibility with rights already granted to recipients, and its own terms. No future commercial arrangement is a prerequisite to distributing this complete Toolify source-and-examples candidate under MIT.

## Maintainer and merge rules

Maintainers should protect release branches with pull requests, required checks and resolved review conversations, and obtain independent review when available. Repository-specific protection settings are not included in this source snapshot.

A green pull request permits a source merge, not release publication. Do not bypass required checks to release. Dependency updates must update the reviewed license inventory as needed; automation does not merge them automatically.

## Stage a candidate locally

From a clean committed checkout with Python 3.12+, Git, the pinned Go toolchain and the platform C compiler:

```sh
make check
export RELEASE_BASELINE="REPLACE_WITH_REVIEWED_BASELINE_COMMIT"
make release-check
python3 scripts/prepare_release.py \
  --version 0.1.0-alpha.1 \
  --output work/releases/0.1.0-alpha.1
cd work/releases/0.1.0-alpha.1
shasum -a 256 -c SHA256SUMS
```

Git-based staging requires the source directory itself to equal the Git repository top-level; an extracted or nested source tree is refused, even if a parent directory is a Git checkout. This root check does not prove that a linked worktree or its object database is free of private history. Separately initialize and review a new standalone repository and its history before any publication. The output directory must be new. The script publishes a completed directory with an atomic no-replace rename. Staging requires macOS or Linux, a system that exposes the corresponding exclusive rename operation, and a filesystem that supports it; there is no overwriting fallback. The immediate output parent must be a directory rather than a symlink; a pre-existing symlink is refused before temporary staging. If publication reports that a directory changed during staging, inspect the output location before retrying. These checks do not protect against an untrusted same-user process modifying ancestor directories, swapping the parent after preflight, or modifying the private temporary stage. The script archives committed source only, refuses dirty/untracked source, tracked private-state paths and tracked `.env` files (except `.env.example`), and produces a deterministic gzip source archive, `manifest.json` and `SHA256SUMS`. It binds the archive and tree to one resolved commit, even if the checkout's HEAD moves during staging. The manifest identifies the exact commit/tree and hashes of dependency pin files. These hashes detect corruption; they are not a publisher signature or independent provenance attestation. No upload, tag or GitHub release occurs.

CI is configured to stage the candidate twice, compare every byte, verify checksums, build the extracted archive and smoke-test its coordinator on both hosts. Verify that those jobs actually pass for the candidate and keep their run links, the exact commit and a sanitized validation report alongside any later approved release. Run the applicable real-host workflow checks before advertising installation support. Git-based contributor commands such as `make check` require a checkout; an extracted source archive can run `make build`, `make vet`, `make test`, `make test-python` and `make license-check` after dependencies are available.

For a local headless smoke test from the new release output directory above,
using the pinned Go compiler and Python 3.12+:

```sh
mkdir extracted
tar -xzf toolify-0.1.0-alpha.1-source.tar.gz -C extracted
cd extracted/toolify-0.1.0-alpha.1
make build
python3 scripts/verify_source_install.py --binary "$PWD/work/bin/workflow" --go "$(command -v go)"
```

The smoke starts a loopback coordinator with a fresh private temporary state,
checks authenticated HTTP, CLI and MCP capabilities, then stops that process. It does not install
or start Cua, run a saved workflow, or verify Linux Bubblewrap/cgroup setup.
The test-created state is removed after the owned process has stopped; existing
state is never selected. It is not a fresh-machine provisioning or platform
support certification.

## Upgrade and rollback rehearsal

`make release-check` requires an explicit `RELEASE_BASELINE` naming a full lowercase immutable commit-object ID present in the current source repository. Without it, or if it is absent, the check fails before staging or building. Do not import private Git history. For a first-source root, use the root commit as the baseline for a self-rehearsal; it exercises only generated fixtures and does not establish compatibility with any prior version or private deployment, nor general upgrade or downgrade compatibility. Later candidates require a separately reviewed ancestor in the selected repository. Once selected, the verifier extracts that baseline, builds its coordinator and a fixture writer against it, then builds the candidate. CI reads the commit ID from the `TOOLIFY_RELEASE_BASELINE` repository variable. A generated-state rehearsal passed in a previous separate source line on Linux and Intel macOS, but that result does not certify another repository or candidate. Run exact-commit CI and the rehearsal for each candidate; candidate-state reverse compatibility and real-profile behavior require their own evidence.

The fixture writer requires a new directory and creates only generated account/environment metadata, an unbuilt saved workflow and an encrypted raw artifact. The verifier starts real baseline/candidate processes on an ephemeral loopback port and checks account metadata, saved source/evidence references, artifact decryption and owner-token preservation. The offline copy helper must refuse while the baseline coordinator owns the state lock; after it stops, the helper creates a backup and restores it into a fresh directory. The verifier then checks the restored state with the baseline. It also reopens the upgraded baseline-generated state with the baseline. Services stop between phases; no live `.state/`, browser profile or deployed binary is used.

The verifier also creates generated `link_outcome` and `json_outcome` policies
with the candidate, checks the exact stored fixture values, takes an untouched
candidate-state backup, and opens a
separate copy with the baseline. It reports changed or missing policies as
`incompatible`, then verifies that the untouched candidate backup can be
restored and reopened by the candidate. A preserved policy in this single
probe is reported as `not_established`, not general reverse compatibility.
If the baseline fails to start or stop cleanly, or the reverse-copy state
cannot be read, the verifier checks backup restoration, reports `inconclusive`
and exits nonzero; it does not infer that the baseline intentionally fenced the
state.
The top-level result is `limited`; a zero exit status means the checks and
reporting completed, not that direct downgrade is supported.

A prior generated-state comparison found that an older coordinator removed new
policy fields when it saved candidate-modified state. The untouched candidate
backup was preserved and restored. Do not assume an older binary can safely open
newer state. Restore a pre-upgrade backup to a new directory for rollback and
reconcile effects made after the backup. The independent source-line baseline
will not establish compatibility with an earlier private deployment.

A separate earlier private-development experiment made a generated `state.json`
field incompatible with an older coordinator and added an incomplete synthetic
evidence journal tail. That older coordinator refused to decode the state, but
its evidence initialization had already removed the tail from the journal and
placed it in quarantine. An incompatible state field alone is therefore not a
no-write downgrade guard for that older coordinator. This experiment did not
use or certify real installation state and was not run against the new
independent source-line baseline.

This is a persistence compatibility smoke test. It does not certify existing credentials, validated executable workflows, running jobs, browser-profile upgrade behavior, external Cua versions or a future schema migration. Those remain separate real-host acceptance criteria in [feature request 17](feature-requests/17-release-readiness.md).

## Operator upgrade procedure

1. Record the running commit, runtime versions and absolute state/profile paths. Finish or reconcile active jobs and captures. Stop the coordinator and confirm it has exited before copying state.
2. Make a private offline backup of the **entire** state directory, including owner tokens, encryption keys, evidence and workflow files. Preserve permissions. Back up external profiles with their own runtime's supported procedure; a state-only backup does not include them. Keep the previous executable/source and runtime versions available.
3. Build the candidate in a separate checkout/output path. Verify its hashes and candidate CI. Plan how enabled schedules and external effects will be prevented or reconciled before starting a disposable copy: the scheduler can dispatch saved workflows even when browser or device adapters are disabled. Once those effects are controlled, test the candidate against a disposable copy of the backup with external adapters disabled before touching the active installation. Never run two coordinators against one state directory.
4. Switch the executable only after the candidate's applicable checks pass. Start with the explicit existing state path and verify accounts, workflows, evidence decryption and adapter readiness. Do not rotate keys/tokens or upgrade external runtimes as an incidental part of this step.
5. To roll back, stop the candidate first. Use the previous executable with the untouched offline backup restored into a **new** private directory. Preserve the candidate's state for diagnosis and reconcile effects created after the backup. Reopening candidate-modified state with an old binary is permitted only when that exact pair has passed compatibility checks; future migrations may forbid it.

For a stopped state directory containing its existing `service.lock`, the
source checkout includes a bounded local copy helper. Replace these paths with
absolute paths; both output directories must be new and their immediate parents
must already exist and not be symlinks:

```sh
python3 -I scripts/offline_state_copy.py \
  --source /absolute/path/to/stopped-state \
  --output /absolute/path/to/new-private-backup
python3 -I scripts/offline_state_copy.py \
  --source /absolute/path/to/new-private-backup \
  --output /absolute/path/to/new-private-restore
```

The helper holds the same exclusive local `service.lock` used by the
coordinator, refuses a held or missing lock, symlinks, hard-linked files and
non-regular source objects, non-private source roots, nested or existing output paths, and copies
only regular files and directories. It checks their bytes and POSIX permission
bits before publishing without replacement. A failure after publication may
leave an output path; inspect it before retrying. The helper does not start a
coordinator, disable schedules or copy external profiles. It relies on all
writers honoring the lock and on supported local macOS/Linux filesystem lock
and rename behavior; it does not guarantee a consistent copy against other
writers or same-user path swaps. It does not certify timestamps, ownership,
ACLs, extended attributes, hard-link identity, crash durability, or external
application effects. Reading can update source access times. Protect both copies
as secrets, use an appropriate backup system if those other properties matter,
and validate restoration before relying on it.

Do not publish private state, raw traces, tokens or unsanitized diagnostic logs with a release. The [readiness checklist](open-source-readiness.md) remains the release gate.
