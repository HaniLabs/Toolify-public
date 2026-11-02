# Linux host desktop discovery and saved workflows

The Linux Space adapter can run on a Linux product host. It uses pinned Cua CLI
0.7.0 and embedded Driver 0.38.0 to attach to an administrator-registered
`direct:127.0.0.1:port` connection. This supports an existing Linux desktop,
including the desktop in the same Cua VM as the product service. No nested VM is
created. Managed `local:name` QEMU targets remain supported.

The public environment API selects an existing registration and an exact window
title; it cannot register an endpoint or supply a token. Direct target names
accept only canonical numeric ports on literal `127.0.0.1`. DNS names, remote
addresses, URL paths and alternate loopback spellings are refused. Both the
readiness query and MCP connection must match the registered ID, endpoint,
provider, location and released Cua state/status contract. Driver attestation,
one exact window, Linux boot ID and application process start ticks are still
required. For a managed VM, the observed `state: running`, `status: ready`
pair is accepted explicitly; stopped or suspended state cannot be paired with
ready. `space.check` remains a point-in-time diagnostic, not an app lease or
proof of authentication.

On Linux, the coordinator records its Cua client PID, process group, kernel boot
ID and `/proc` start ticks before issuing MCP requests. Process metadata is read
through an open process-directory descriptor to avoid combining different PID
incarnations. Start requires a new owned process group and current-user process.
Normal closure and owner cleanup verification check recorded client identities
and a bounded process-group inventory, including registered observer groups. A
final kernel signal-zero group query prevents a helper fork/exit race from hiding
a new member between directory enumeration and stat reads. No signal is delivered.
Individual zombie clients count as exited, but an unreaped group conservatively
retains the Linux cleanup fence. Permission, parse, inventory and identity failures refuse
cleanup. The same canonical-home Space lease remains held until a cleanup receipt
is persisted. Ownership from another host OS is refused.

Cleanup proves host client quiescence only. It does not terminate the shared
Cua daemon or application, replay an uncertain action, prove app state integrity,
or cover unrelated clients and helpers that escape the recorded process groups.

## Setup and verification

Install the pinned CLI into the Linux test host with the inspected official
installer, using `--cli-only --version 0.7.0 --prefix <private-cli-prefix>
--no-modify-path --no-onboarding`. Register the existing authenticated desktop
endpoint using `cua spaces add`, a private `CUA_HOME`, and `CUA_ENV_TOKEN` loaded
locally from the host's token file. Do not put that token in environment records,
command arguments, reports or chat. Create the home and its sandbox state directory
before running verification; both paths are caller-configured.

Saved Go execution additionally requires the Bubblewrap and delegated cgroup v2
setup in [linux-execution-sandbox.md](linux-execution-sandbox.md). The existing
agent-authored field-reading example now selects `WORKFLOW_BROKER_SOCKET` on Linux.
Operation policy, grants, protected UI comparison and result checks remain in the
coordinator outside the sandbox.

From the Mac workspace, run against the existing Linux arm64 Space:

```sh
python3 scripts/verify_linux_host.py \
  --space <configured-space-name> --daemon <daemon-socket> \
  --host-cli <local-cli-path> --host-cua-home <local-cua-home> \
  --guest-cli <guest-cli-path> --guest-cua-home <guest-cua-home> \
  --guest-go <guest-go-path>
```

`--host-cli` names the local installation that transfers files and dispatches
guest commands; `--guest-cli` names a separate installation inside Linux that
registers the embedded fixture. The local Cua home supplies the registration
used by local transfer and exec commands. Guest CLI and home paths are used
only inside the guest shell.
When running the lower-level Linux host workflow verifier directly, set
`WORKFLOW_TEST_SPACE`, `WORKFLOW_LINUX_GO`, `WORKFLOW_LINUX_CUA` and
`WORKFLOW_LINUX_CUA_HOME` to the guest's configured values. It refuses missing
settings rather than selecting a private host configuration.

The verifier copies pinned source dependencies and a cross-compiled product into
a new private directory in that Space. It runs Linux race tests and vet for the
adapter, then starts private product services under a temporary delegated
systemd unit. The controlled Cua form is retained. The verifier exercises a live
client refusal across a coordinator crash, lease contention, persisted cleanup
receipts, no task replay and unchanged app state. It then runs fresh Cua discovery,
protected UI/Go comparisons, held-out state after restart, API/MCP/CLI jobs,
scheduling, cancellation and revocation. The controlled catalog then exercises
D-Bus discovery, direct declared IPC, protected results, forged-output refusal
and closure of both observer clients. Its reports are copied to
`outputs/linux-host-*.json` and `outputs/linux-host-spaces-race.txt`; private
product states and evidence remain in the reported guest directory.

Browser discovery and saved browser workflows are described separately in
[linux-browser.md](linux-browser.md). This native path does not enable password delivery,
production app authentication, Windows adapters or arbitrary native APIs. Direct
browser regression remains on the Mac host. Controlled fixture verification and
kernel process tests do not certify other distributions, architectures or apps.
