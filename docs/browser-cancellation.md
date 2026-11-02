# Browser cancellation and bounded cleanup

Capture authority and the owned MCP process lifetime are separate. Canceling a browser capture immediately refuses new Cua actions, cancels its observer, and starts coordinator teardown. The MCP process gets at most five seconds to complete orderly browser/session cleanup. If startup or an RPC remains stuck, that grace deadline terminates the process. The direct Python wrapper and its native child occupy a private process group so forced cancellation can end both. The browser itself remains separately owned and is closed by the existing identity-checked lifecycle.

Direct Driver and the private Spaces MCP route use this lifetime boundary. Spaces still stops only its private runtime and removes its own registration; the shared provider is untouched. Native desktop and Android lifetime implementations are unchanged. Normal explicit closure stops the cancellation watcher and reaps the child. Already-canceled startup is refused.

An action that returns after its request/capture context was canceled is not recorded as successful. The requesting context also guards the pre-action snapshot, so a stuck preliminary observation can be interrupted. In-flight work may have reached the app before cancellation; cancellation does not prove that its effect was undone.

Clean cancellation leaves the capture interrupted and the task canceled, with no cleanup error. A new authorized capture may then use the same environment. Forced Driver termination retains cleanup uncertainty and the admission fence. Owner-only read-only process/profile proof is still required to clear that fence; recovery preserves the original failure and never replays the canceled action.

The regression covers cancellation cleanup when the browser has exited gracefully. Unit process tests cover cleanup after cancellation, startup refusal, a stuck RPC with a real child process, and immediate authority refusal. `scripts/verify_browser_cancellation.py` exercises actual direct and Spaces browsers, temporary/named profiles, controlled cookie reuse, task cancellation, account disconnect/reconnect, restart and a deliberately held local navigation. Its helper `scripts/verify_browser_cleanup` only reads private test ownership and verifies process/profile quiescence; it never signals processes.

The cancellation verifier requires an already-built product binary, its cleanup probe, and the selected Cua executables/runtime and Spaces home:

```sh
work/venv/bin/python scripts/verify_browser_cancellation.py \
  --binary /path/to/product-binary \
  --probe /path/to/browser-cleanup-probe \
  --cua-driver /path/to/cua-driver \
  --spaces-cua /path/to/spaces-cua \
  --spaces-runtime /path/to/spaces-runtime \
  --spaces-home /path/to/spaces-home
```

Replace these placeholders with paths to the intended local executables and
Spaces home. The verifier creates its own temporary coordinator state and
controlled fixture; it does not treat the placeholders as deployment defaults.

These checks concern controlled local macOS browser runtimes. They do not establish cancellation of arbitrary remote/native hosts, undo application writes, prove trailing evidence complete, or establish arbitrary production credential persistence. A forced cancellation may still require explicit owner recovery.
