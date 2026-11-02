# Authenticated Android host inventory

`android.remote_host.check` is an owner-only first step toward authenticated remote device hosting. It connects to a fixed SSH endpoint, verifies an explicit Ed25519 host-key fingerprint, supplies a separate Ed25519 client key, and invokes exactly `workflow-android-host-v1 inventory`. The host queries only its already-running loopback ADB server. It never selects a device, starts ADB, forwards debugging ports, opens a PTY, installs apps or issues UI/shell commands to a device.

An internal host-owned attachment/lease/cleanup transport is now implemented separately (android-remote-control.md). The experimental public android-remote integration is described in android-remote-capture.md. The existing `android-usb` environment still requires its configured local ADB host and is not silently redirected through SSH. Host inventory is not proof of a physical device, app readiness, account isolation or authorization to interact.

## Explicit host and client setup

Provision a dedicated SSH service account/key on the intended device host. Install this repository's Android integration and pinned Cua Sandbox 0.9.1 environment there. The restricted host command uses those installed Cua transport primitives for host-only ADB queries. It does not modify or embed the separate Cua checkout.

Create a private mode-0600 regular host file with a stable owner-selected UUID and the intended existing local ADB endpoint:

```json
{"host_id":"12345678-1234-1234-1234-123456789abc","adb_address":"127.0.0.1:5037"}
```

Use OpenSSH's `restrict` authorized-key option and a forced command that executes:

```text
/absolute/pinned/python -I /absolute/program/integrations/android/remote_host.py /absolute/private/host.json
```

For a dedicated sshd instance, the verifier uses `AuthenticationMethods publickey`, `PasswordAuthentication no`, `KbdInteractiveAuthentication no`, `DisableForwarding yes`, `PermitTTY no`, `PermitUserEnvironment no`, `PermitUserRC no`, an explicit `AuthorizedKeysFile`, and `ForceCommand` with that fixed invocation. For an existing shared server, restrict only the intended test/service key with its `command="..."` and `restrict` options; do not replace unrelated users' configuration. The host helper permits only fixed inventory/control/cleanup verbs. Control and cleanup additionally require an explicit host device mapping; see android-remote-control.md for that transport and android-remote-capture.md for product admission. A client-side configuration alone does not establish that the server enforces these restrictions; verify the server deployment independently. OpenSSH documents [forced commands and restricted keys](https://man.openbsd.org/sshd).

Obtain the server's Ed25519 host-key fingerprint through an independently trusted administrative channel. Do not trust a first unauthenticated network scan as identity proof. The controller's private mode-0600 startup JSON selects one host:

```json
{
  "address":"192.0.2.10:22",
  "user":"workflow",
  "host_id":"12345678-1234-1234-1234-123456789abc",
  "host_key_sha256":"SHA256:REPLACE_WITH_VERIFIED_ED25519_FINGERPRINT",
  "identity_file":"/absolute/private/dedicated_ed25519_key"
}
```

The example IP/fingerprint are placeholders, not a working endpoint. Address must be a literal unicast IP with canonical port; hostnames, unspecified/multicast addresses and zero ports are refused. The client key must be an unencrypted private Ed25519 key in a private regular file. Configuration and key files have 16-KiB and 64-KiB bounds and reject symlinks at the final path component. Windows private-file ACL validation is not implemented. Startup validation fails before creating service state.

Start the coordinator with `--android-remote-host-config /absolute/private/client.json`. Configuration and the signer are loaded at startup; replacing/deleting the local key file requires a service restart to change the loaded authority. Revoking that key on the SSH server affects subsequent connections without a coordinator restart. No password, agent, ambient SSH configuration, implicit key discovery or trust-on-first-use fallback is used. Secrets are not returned through API/MCP or saved in normal service state. The SSH client is `golang.org/x/crypto/ssh` v0.58.0, pinned in go.mod/go.sum, with only Ed25519 host keys admitted; see the [primary package documentation](https://pkg.go.dev/golang.org/x/crypto/ssh).

## API, bounds and provenance

Call `android.remote_host.check` without arguments through `/v1/call`, CLI, or MCP `android_remote_host_check`. Account grants cannot delegate it; per-call endpoint, command, key and ADB overrides are refused. `capabilities.android_remote_host` advertises only configuration and this inventory scope.

Each request opens a fresh authenticated SSH connection with a single 15-second deadline, including dial, handshake, command and response. No local subprocess or debug listener is opened by the controller. A fresh 256-bit nonce, protocol ID, expected host UUID, Cua 0.9.1 assertion and ADB protocol 41 must all match. The host bounds request input to 4096 bytes, uses a five-second command deadline and a three-second ADB observation deadline. It sends only `host:version` and `host:devices-l`. Those separate queries are not an atomic inventory snapshot.

Remote stdout is bounded to 256 KiB. The controller independently parses the ADB inventory with the existing 65,535-byte/128-device limits and duplicate-identity refusals. Raw stdout, stderr, server error text, private paths, key data and endpoint configuration are withheld from normal results. A malformed response, missing ADB server, wrong host key/key/UUID/version/nonce, nonzero command exit or timeout returns `unavailable`, never a cached or empty successful inventory. Cancellation closes the owned connection; it does not stop the remote host or ADB server.

`ssh_authenticated` describes whether the pinned SSH session was established. The server controls its own account policy; the controller does not attest that policy. `status: observed` additionally requires a valid current protocol response. Host UUID, Cua version and device metadata are assertions made by that authenticated host, not hardware attestation. Device serials/model/USB topology remain owner-only metadata and are not placed in audit text. The operation is audited without the returned inventory.

## Verification and remaining work

```sh
export WORKFLOW_TEST_SPACE="<registered-space-id>"
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/workflow-remote-host ./cmd/workflow
work/venv/bin/python scripts/verify_android_remote_host.py
WORKFLOW_TEST_GO="$PWD/work/tools/go/bin/go" GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go test -race ./...
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go vet ./...
```

The verifier creates test-owned SSH and ADB resources. Real host configuration and private device information are not included in this source snapshot.

Go protocol tests exercise actual encrypted SSH handshakes plus stale nonce, malformed/duplicate inventory, size limits and cancellation. Python tests prove that only the two host services are sent and no transport connect/device command occurs. These tests do not establish another physical host's deployment, network reachability, physical-device operation, cross-host leases or remote cleanup. Those remain required before remote capture can be admitted.

Evidence: `outputs/android-remote-host-checks.json`, `outputs/android-remote-host-browser.json`, and `outputs/android-remote-host-tests.json`.
