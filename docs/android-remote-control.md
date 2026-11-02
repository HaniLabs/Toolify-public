# Internal remote Android control transport

The program has an internal Go `RemoteControl` client and a restricted host-side control protocol. Product integration now uses the experimental `android-remote` environment described in android-remote-capture.md. This page records the transport protocol and its earlier independent validation; the product report is separate. Neither loopback verifier establishes a separate physical remote host.

Cua Sandbox 0.9.1 remains the device interaction owner. The host uses the existing attached ADB transport, `Device` wrapper and Cua `Mobile` controls. There is no forwarded ADB listener and no agent-facing arbitrary shell operation. The remote host's ADB server/device remain externally owned.

## Host authority and device selection

The existing SSH host configuration may now include an explicit `devices` mapping:

```json
{
  "host_id":"12345678-1234-1234-1234-123456789abc",
  "adb_address":"127.0.0.1:5037",
  "devices":{
    "phone":{"serial":"OWNER_SELECTED_USB_SERIAL","package":"com.android.settings"}
  }
}
```

One to sixteen mappings are accepted; duplicate serials, unsafe IDs, emulator/network serials and invalid package names are refused. A configuration without `devices` continues to permit inventory only. The client selects a mapping ID, not an ADB endpoint, serial, package, script, state path or shell command. The SSH service key has authority over the mappings permitted by that host configuration; it is not an application agent credential.

The forced-command entrypoint accepts exactly three verbs: `workflow-android-host-v1 inventory`, `workflow-android-host-v1 control` and `workflow-android-host-v1 cleanup`. The latter two use `workflow-android-control-v1` envelopes with a fresh nonce, expected host UUID, exact device ID and a new 32-hex session ID. The host selects the configured serial/package. The Go client pins the same Ed25519 SSH host key and uses an explicit client key, as documented in android-remote-host.md.

`StartRemoteControl` requires a callback that durably records host authority and the session/device IDs before the SSH control command is dispatched. It never treats the remote PID as a local process identity. Cleanup requires the same recorded host address, SSH user, host UUID, server-key pin, device ID and session ID. Changing the client key does not change the resource identity, but the SSH server must authorize the replacement key.

## Lease, receipts and interruption

The host takes the same installation-wide serial `flock` and durable `attachment.json` marker used by local USB attachment. A live remote control session excludes cooperating local and remote helpers, including other coordinator state roots. A prior marker that is not released refuses admission. Different installations, host users, manually issued ADB commands and host administrators remain outside this cooperating-helper guarantee.

Durable intent precedes the first device command. Every operation records dispatch before calling Cua and records a pending receipt before emitting its result. Protocol requests carry a strictly increasing sequence and an acknowledgement of the previous reply. A normal release is a distinct request acknowledging all prior replies; it closes the transport, durably marks release and returns a release receipt. The client requires both that receipt and a successful SSH command exit. Neither socket closure nor process exit by itself proves release.

EOF, a malformed sequence, timeout, canceled/in-flight operation, failed result delivery or coordinator loss leaves the shared marker uncertain. The helper does not replay an action. The marker includes the last operation name and sequence but no raw arguments, UI or credentials. The existing local USB adapter also refuses the unresolved remote marker. Transport loss cannot establish whether a dispatched action had an effect; the owner must inspect/reconcile the device before cleanup can authorize new work.

The Go client sends authenticated heartbeats every ten seconds without device commands. Host receipt acknowledgements advance the durable sequence. Host idle timeout is 45 seconds, control lifetime is 30 minutes, device action budget is 100 and total protocol-request budget is 10,000. Device calls are bounded to 90 seconds. Input frames are at most 32 KiB, output frames at most 8 MiB. Startup is bounded to 30 seconds on the client, with a five-second host bootstrap-input deadline. These limits are explicit; timeouts do not trigger retries.

## Cleanup is a held proof followed by a commit

The restricted cleanup command must find the exact prior remote ownership record while acquiring the same serial lease. It sends no device commands. The returned proof describes host control release under that lease and its limits; it does not verify an action's business outcome. A missing, changed or unrelated ownership record is refused.

The coordinator must save its cleanup receipt first, then call `Commit`. Only this explicit commit marks the shared device released. Closing an uncommitted guard or losing the connection leaves the previous fence unchanged. The guard retains the lease until it closes. A commit whose acknowledgement is lost remains uncertain to the coordinator; matching owner verification can be repeated without replaying an action. The cleanup session has a 30-second lifetime, so the coordinator must verify the guard is still live when saving/committing its receipt.

This is currently an internal transport contract. Product owner authorization, account/environment binding, durable capture ownership, evidence encryption/provenance, cleanup receipt persistence and error settlement must be integrated before exposing remote captures. The verifier explicitly persists a private receipt before committing; it is not the public product recovery implementation.

## Verification

Build both binaries before starting the emulator; avoid heavy Go suites during the live emulator check:

```sh
export WORKFLOW_TEST_SPACE="<registered-space-id>"
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/verify-android-remote-control ./scripts/verify_android_remote_control
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/workflow-remote-control ./cmd/workflow
work/android/venv/bin/python scripts/verify_android_remote_control.py
work/android/venv/bin/python -m unittest integrations.android.test_remote_control -v
WORKFLOW_TEST_GO="$PWD/work/tools/go/bin/go" GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go test -race ./...
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go vet ./...
```

The live harness uses a real restricted OpenSSH server on a test host and a separately owned Cua emulator with synthetic inventory metadata. It does not establish remote physical-host or production-network behavior.

Host unit tests use a stub `Device` for deterministic lifecycle boundary failures, including lost result delivery, cancellation and idle expiry. They also use the actual local attached helper to verify the shared serial fence. Go tests use real encrypted SSH protocol fixtures to verify ownership checkpoint ordering, sequence checks, refusal versus uncertainty, cancellation, acknowledged shutdown and cleanup commit/abort. Fixture evidence is separate from the live Cua result.

Device artifacts and ownership receipts are private and must not be committed or shared as release evidence without review.

## Interrupted admission before a host marker

Cleanup can now fence an exact never-admitted session when the shared device marker is absent or belongs to a released session. Under the serial lease it writes a session-only tombstone before returning proof, then requires explicit commit. Neither abandoned cleanup nor later activity can reuse that session ID. It never overwrites a foreign released marker, and refuses live/uncertain foreign ownership, invalid prior session state or changed owner binding. This closes delayed SSH admission races; it does not establish an interrupted device action's outcome. Product preparation checkpoints and real crash tests are documented in android-remote-capture.md.
