#!/usr/bin/env bash
# Test-owned baseline checkout/state only. Never installs or publishes a release.
set -euo pipefail
cd "$(dirname "$0")/.."
root="$(pwd -P)"
# Ignore Git environment overrides: an unrelated parent or overridden worktree
# must never become the source of a release rehearsal.
git_safe() {
  env -i PATH="$PATH" HOME="${HOME:-/}" GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null git "$@"
}
if ! top="$(git_safe rev-parse --show-toplevel 2>/dev/null)" || [[ "$(cd "$top" && pwd -P)" != "$root" ]]; then
  printf '%s\n' 'Release check requires the source root to equal the Git repository top-level directory.' >&2
  exit 1
fi
baseline="${RELEASE_BASELINE:-}"
if [[ -z "$baseline" ]]; then
  printf '%s\n' 'RELEASE_BASELINE must name a separately reviewed baseline commit in this independent repository; do not import private history.' >&2
  exit 1
fi
if [[ ! "$baseline" =~ ^([0-9a-f]{40}|[0-9a-f]{64})$ ]]; then
  printf '%s\n' 'RELEASE_BASELINE must be a full lowercase immutable commit ID, not a branch or symbolic name.' >&2
  exit 1
fi
if ! baseline_type="$(git_safe cat-file -t "$baseline" 2>/dev/null)"; then
  printf '%s\n' 'The selected release baseline is not present locally; choose a reviewed baseline in this repository. Do not import private history.' >&2
  exit 1
fi
if [[ "$baseline_type" != "commit" ]]; then
  printf '%s\n' 'The selected release baseline ID must identify a commit object, not a tag or another object.' >&2
  exit 1
fi
if ! git_safe merge-base --is-ancestor "$baseline" HEAD >/dev/null 2>&1; then
  printf '%s\n' 'The selected release baseline must be an ancestor of the current candidate.' >&2
  exit 1
fi
candidate="$(git_safe rev-parse --verify 'HEAD^{commit}')"
if [[ "$baseline" == "$candidate" ]]; then
  baseline_kind="self"
  printf '%s\n' 'FIRST-SOURCE SELF-REHEARSAL: baseline and candidate are the same commit. This does not test a prior version or any private deployment.' >&2
else
  baseline_kind="ancestor"
  printf '%s\n' 'SOURCE-LINE REHEARSAL: generated-state checks do not certify earlier private deployments or general downgrade compatibility.' >&2
fi
go_bin="$(command -v "${GO:-go}")"
python_bin="$(command -v "${PYTHON:-python3}")"
# Resolve relative tool overrides before building inside the extracted baseline.
[[ "$go_bin" = /* ]] || go_bin="$root/$go_bin"
[[ "$python_bin" = /* ]] || python_bin="$root/$python_bin"
mkdir -p work
scratch="$(mktemp -d "$root/work/release-check.XXXXXX")"
trap 'rm -rf "$scratch"' EXIT
git_safe archive "$baseline" | tar -xf - -C "$scratch"
"$python_bin" scripts/adapt_release_fixture.py \
  --candidate-go-mod go.mod \
  --baseline-go-mod "$scratch/go.mod" \
  --source scripts/release_fixture/main.go \
  --scratch-root "$scratch" \
  --output scripts/release_fixture/main.go
(
  cd "$scratch"
  "$go_bin" build -trimpath -buildvcs=false -o before ./cmd/workflow
  "$go_bin" build -trimpath -buildvcs=false -o seed ./scripts/release_fixture
)
"$go_bin" build -trimpath -o "$scratch/candidate" ./cmd/workflow
"$python_bin" scripts/verify_release_state.py --before "$scratch/before" --candidate "$scratch/candidate" --seed "$scratch/seed" --go "$go_bin" --baseline-kind "$baseline_kind"
