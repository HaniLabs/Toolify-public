# Owned-browser process evidence on macOS

An immutable browser environment can opt into `host_processes: true`. Cua still owns browser interaction. The separate collector reads the macOS kernel process inventory and admits only the current user's owned browser root and sampled descendants. It rechecks the root PID and kernel birth identity before and after every inventory; a reused root PID or missing root fails collection.

The process collector uses the existing collector lifecycle: start after Cua establishes browser ownership, stop and drain before browser shutdown, merge its status and missing-data reasons into terminal capture coverage. Unsupported platforms and Android environments reject the option. Omission defaults to disabled, including existing environments. `capabilities.host_processes` reports the platform support and bounds. It introduces no new interaction API or MCP tool.

## Recorded evidence

`host.process.sample` contains the process PID, kernel birth identity and state code, last observed parent PID/identity, bound browser root identity, and host sample start/end timestamps. Child birth time must not precede the observed parent. A child identity absent from the next admitted tree produces `host.process.absent`, preserving its previous parent epoch. This records an absence from the sample, **not a verified process exit**. The root's parent PID can be recorded, but its external parent is not admitted or assigned a captured identity.

The first sample is taken during capture setup; subsequent samples run once per second. A sample admits at most 64 processes including the root, through four descendant levels. Each capture permits at most 4096 process events. Reaching that cap stops the collector and marks partial coverage. Depth/count/ambiguous-parent omissions also mark partial coverage; their counts describe observations, not unique missing processes. Store or inventory failures fail the module and the final capture status while cleanup still runs.

No command lines, executable names, environment variables, paths, memory contents or payloads are collected. Event metadata uses existing account permissions, persistence and retention. `evidence.search` can filter it by `process_id`, action, run and kind; MCP and CLI use the same checks. Completed events export through the pinned Cua Bench recorder unchanged.

Host wall time describes the collection interval. Its duration is recorded as timing uncertainty; these are not kernel event timestamps or atomic cross-process snapshots. Action links indicate the coordinator action window at metadata association time and have `status: inferred`. Parentage is an observed relationship; neither timing nor parentage proves that a process caused a request. CDP network events retain the existing browser-owner PID and their explicit lack of renderer/helper attribution.

## Limits

One-second sampling can miss short-lived processes. Detached/reparented helpers, other-user processes, shared services and unrelated trees are not captured. Descendant identities are sampled rather than monitored by a kernel event stream. This collector does not provide process names, threads, CPU/memory accounting, syscalls, IPC, function arguments, connection attribution or native desktop interaction. It cannot fill gaps in Cua's native desktop permissions.

An owner-run read-only permission recheck found that required desktop permissions were unavailable for the host responsibility chain; direct capture readiness was not checked. The host-specific permission state and raw diagnostic are omitted. No permission setting was changed by that check, and it did not establish a native desktop outcome.

## Reproduction and verification

Run the documented controlled catalog fixture on its configured loopback endpoint, then:

```sh
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -race -o work/workflow-processes ./cmd/workflow
work/venv/bin/python scripts/verify_processes.py
WORKFLOW_TEST_GO="$PWD/work/tools/go/bin/go" GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go test -race ./...
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go vet ./...
```

The verifier starts its own private service and runs real Cua discovery, protected cookie handoff and three fresh UI/Go comparison cases with the collector enabled. It checks observed root/helper identities and parent chains, inferred action links, process-filtered HTTP/MCP reads, foreign-account/principal denial, default opt-out, exact process-event Bench save/reload, and evidence/configuration persistence after restart. Existing agent-authored Go source is reused for regression; the harness does not generate Go from process events. Controlled sign-in expiry/wrong-account recovery and a post-restart saved Go read remain part of the check. The report is `outputs/process-capture-checks.json`.

The verifier exercised browser-tree process sampling, inferred action links, captures, saved/recovered/restarted jobs and fresh validation cases. Bench preserved process events exactly. Host-run-specific counts and detailed measurements are omitted. The full race suite and `go vet ./...` passed.

Focused tests separately cover recycled/ambiguous root identities, impossible parent epochs, count/depth limits, absence with a reused parent PID, the exact event cap and drain. A real kernel test scopes collection to a child shell and its helper while excluding the test process and an unrelated sibling.

## Native application extension

`host_processes` also supports a bound `macos-native` application and its sampled
descendants. Permission state is specific to each host and is not reported here. See
[native-process-capture.md](native-process-capture.md) for native lifecycle,
limits and actual helper-process verification.
