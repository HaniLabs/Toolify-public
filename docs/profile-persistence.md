# Named browser profile persistence

On the validated macOS host, normal shutdown now gives the exact Cua-owned named browser a bounded opportunity to flush its own profile before Cua ends the session. It does not export, restore or inject cookies; Chrome persists genuinely issued state in its existing named profile.

## Cause and measured correction

The original `end_session` → Driver EOF path lost the controlled fixture cookie on three reopen checks, despite reusing the same profile directory. Waiting for Driver to exit did not fix it. The pinned Cua source's [`ManagedBrowser::drop`](https://github.com/trycua/cua/blob/88b4b63fdf36b611bbc00c287840e821b649c193/libs/cua-driver/rust/crates/cua-driver-core/src/browser/prepare.rs#L309) force-kills the owned process group before waiting. That source is a read-only reference; this project has not patched Cua.

A controlled comparison reproduced zero matching cookie rows and failed identity after current shutdown. Sending `Browser.close` to the owned browser first produced one cookie row and successful identity on reopen. This supports interrupted browser flushing as the cause in that experiment. Merely retaining profile files, which Cua's [named-profile contract](https://cua.ai/docs/cua-driver/guides/browsers) provides, did not establish persistence of recently issued cookies under forced termination.

## Lifecycle and authority

1. Cua prepares the isolated named browser. The adapter records its PID and macOS kernel start time; its observer endpoint is obtained from that owned process's profile.
2. Capture stop drains and disconnects the observer first.
3. For named profiles only, the adapter rechecks the kernel identity and current owned endpoint. It refuses changed, missing, remote or ambiguous identities/endpoints. The same kernel identity is checked again after dialing.
4. It sends exactly `Browser.close` over the verified loopback endpoint and waits at most two seconds for the original process to exit. A protocol reply, socket EOF or PID reuse is not accepted as proof of that exit. A zombie counts as exited; Cua remains responsible for reaping it.
5. Cua `end_session` and Driver cleanup still run. If graceful closure cannot be verified, that fallback and its reason are recorded explicitly.

This is a limited lifecycle adapter for a demonstrated persistence gap. It is not another UI automation owner. It does not close user-owned browsers, change Cua's source, modify profile databases or create a replacement credential store. Disposable profiles retain their existing lifecycle.

`capabilities.named_profile_shutdown` advertises platform availability and the measured scope. `capture.stop`, `capture.get` and the completed coverage event expose `profile_shutdown` for a named profile:

```json
{"requested":true,"method":"owned CDP Browser.close before Cua end_session","graceful_exit":true,"fallback":false}
```

Fallback includes a content-free `reason` and `graceful_exit:false`. It means persistence was not established by graceful shutdown. Cleanup errors remain separate and retain the existing account fence. Successful capture completion alone does not prove authentication or every storage type persisted. Initialization failures before the owned browser endpoint is established may have no shutdown report.

The account's named-profile mapping and environment lease remain in force. Disconnect/revocation prevents unauthorized use and erases protected Go handoff material as previously documented; it does not delete browser profile files or revoke the provider's session. After reconnect, any fresh handoff must independently verify server acceptance and the expected account.

## Validation and remaining scope

The self-contained regression starts a private service and a controlled catalog fixture:

```sh
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -race -o work/workflow-profile ./cmd/workflow
work/venv/bin/python scripts/verify_named_profiles.py
```

Real Cua signs two different fixture identities into distinct named profiles. Each profile reopens three times without another sign-in. The server confirms its original identity, and a public localStorage note persists only in its own profile. Aggregate database inspection confirms a persistent cookie row without reading or reporting its value. A separate check shuts the service down while a named browser is active; the interrupted capture retains graceful-close evidence and the next service instance reuses the correct signed-in state. Server-side expiry and a wrong identity are still refused before correct recovery.

Unit tests cover kernel live/exited identity, changed PID identity, missing/changed/remote endpoint, identity change after connection, acknowledgement/EOF without process exit, timeout and explicit fallback. The ordinary race suite includes actual macOS sandbox tests; the live harness also uses a race-enabled service.

Verified scope is Cua Driver 0.37.0 on this macOS host, the fixture's `HttpOnly; SameSite=Strict; Max-Age=600` cookie, and localStorage. Session-only cookies, other storage types, crash/power-loss durability, arbitrary providers, MFA/passkeys, Windows/Linux profile lifecycle and Android state remain unverified. Forced cancellation or a timeout can still interrupt flushing. Generic production authentication and vault integration remain separate unfinished requirements.
