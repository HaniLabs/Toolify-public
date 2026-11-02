# Linux host browser discovery and saved Go

The Spaces browser adapter can run inside the existing Linux desktop.
The host selects `browser_runtime=spaces`, supplies pinned Cua CLI 0.7.0 and
standalone `cua-spacesd` 0.7.0 executables, and provides the desktop environment.
The direct Cua Driver route remains macOS-only. Each capture starts its own
loopback authenticated runtime and embedded MCP client with a private registry;
it does not register through or terminate the shared desktop daemon.

The browser PID comes from Cua's prepared binding. The adapter reads only that
PID's bounded `/proc` command and resolves the isolated profile's observer
endpoint. It records the host OS, boot ID, kernel start ticks, controller ancestry
and dedicated process groups before opening capture. Chromium can expose its
command line as one flattened argument; the parser still requires exactly one
profile flag within the private profile root. Named profile leases preserve
account separation and prevent concurrent use.

Persisted checkpoints distinguish no dispatch from possible browser launch.
Owner cleanup verification refuses while a recorded controller, browser group,
or process referencing the private directory/profile remains. It also requires
kernel confirmation that Linux groups are absent, including unreaped members.
Incomplete process inventories retain the fence. Cleanup does not prove an
application outcome or authorize replay after an uncertain operation.

## Input delivery

Cua Driver 0.38.0 refuses trusted background browser clicks on Linux. That
refusal remains the default. Controlled fixture discovery explicitly passes
`input_route: "dom_event"`, the documented synthetic DOM route. Saved interactive
workflows can use it only when the owner sets `input_route` on the immutable
click-control policy. The workflow cannot select or override this policy, and a
refused click is never retried through another route. Policies can explicitly
select `trusted` as well; selecting it does not make unavailable delivery work.

The agent-authored interactive catalog example uses `WORKFLOW_BROKER_SOCKET`
when the Linux host provides it. Host operation policy, grant checks and protected
outcome comparisons remain outside the saved-code sandbox. Bubblewrap and a
delegated cgroup with memory and process controllers are required as described
in [linux-execution-sandbox.md](linux-execution-sandbox.md).

## Verification

The adapter report is `outputs/linux-browser-adapter.json`. It records real
Cua/CDP capture, profile persistence and isolation, cleanup after failed
checkpoints, and the default trusted-click refusal followed by an explicitly
selected synthetic click. This report alone does not verify public workflows.

Run the broader verifier on the existing arm64 Space:

```sh
python3 scripts/verify_linux_browser_host.py \
  --space <configured-space-name> --daemon <daemon-socket> \
  --guest-cli <guest-cli-path> --guest-go <guest-go-path> \
  --guest-cua-home <guest-cua-home> \
  --guest-browser-runtime <guest-runtime-path>
```

The wrapper supplies its explicit guest configuration to the browser
verifiers. If running either guest verifier directly, set
`WORKFLOW_LINUX_CUA`, `WORKFLOW_LINUX_BROWSER_RUNTIME` and
`WORKFLOW_LINUX_GO` to configured guest paths. The inspected runtime archive
`cua-spacesd-linux-aarch64.tar.gz` from release `cua-spacesd-v0.7.0` has SHA256
`f29751aace018bf43dd9d12862be4989f62f15d3f617c77cb4aff4fab980e7ac`.
The verifier carries the required
display and session-bus environment into a private systemd unit with delegated
cgroups. It retains guest evidence and
copies reports to `outputs/linux-host-*` with the overall result in
`outputs/linux-browser-host-verification.json`.

The controlled Linux arm64 suite passed API/MCP/CLI capture and cleanup, restart
and profile reopen, fresh authenticated HTTP and interactive Go comparisons,
identity recovery, delegation checks, scheduling
and revocation. Execution receipts confirmed cgroup limits, namespaces
and child exit. Coordinator SIGKILL tests covered each persisted phase:
not-started, prepared, runtime-started, client-started, dispatch-enabled and
browser-owned. Each retained the restart fence until owner verification, then
permitted a new capture. Linux race tests and vet passed for linuxproc, cua,
spaces, interactive and service. See the named reports; these are controlled
runtime results on Ubuntu arm64.
No Linux Keyvault password delivery is enabled. Controlled cookie identity
handoff is distinct from production authentication. These checks do not certify
other Linux distributions, architectures, desktop servers, or arbitrary sites.

A subsequent exact-release run exposed a Linux monitor error: `poll` returned
`EINTR` and the monitor killed a healthy saved process before operation
dispatch. The corrected monitor retries only interrupted polls, within the same
deadline and a finite attempt bound; other failures still stop execution. This
also covers final pidfd exit verification. The verifier now runs the real Linux
containment/resource suite as well.

The final candidate passed the public suite, crash-boundary checks and the Linux
sandbox suite after the monitor correction. The macOS release and Spaces adapter
also passed their controlled browser/Go and adapter checks. The Linux service
checks used a configured test Space; no persistent Linux deployment is claimed.
See `outputs/linux-browser-summary.json` for the recorded result.
