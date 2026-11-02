# Linux hybrid Cua and HTTP execution

The hybrid catalog example now explicitly supports the host-provided Unix
operation broker. A Linux saved Go process uses `WORKFLOW_BROKER_SOCKET` for the
combined Cua/HTTP channel; the existing Mac route uses its scoped loopback
capability. The source never receives the site cookie or direct site networking.
This uses the existing hybrid runner and Linux sandbox.

The owner policy selects the page, exact controls, permitted HTTP operation and
synthetic `dom_event` click delivery. Go cannot supply arbitrary Cua bindings,
URLs, headers or credentials. Both UI and HTTP operation grants are required.
The host verifies the active browser identity and selects scoped cookies before
an authenticated read. A synthetic click is an explicit policy choice; trusted
background clicks remain unavailable on the measured Linux runtime.

The controlled fixture requires Cua to prepare the requested query in the
browser's session before its fixed HTTP operation accepts that query. This
makes a UI-only result or an unprepared HTTP request insufficient for validation.
Two fresh changed-input UI/Go comparisons exercise the combination. A deliberate
unprepared request receives HTTP 409 and cannot become a validated workflow.

The runtime check expires the fixture session while saved Go is running. The
job pauses for sign-in, rejects the wrong identity, and resumes with the same
job ID, capture and browser process after the expected identity is restored.
It also checks exhausted recovery attempts, duplicate cancellation, scheduled
recovery, permission revocation and terminal browser cleanup. This is controlled
session recovery, not proof of production provider authentication or Keyvault
password delivery.

## Reproduction

Use the existing Linux arm64 Space and pinned desktop/browser runtime described
in [linux-browser.md](linux-browser.md). Replace the quoted
`<registered-space-id>` and `<daemon-socket-path>` placeholders below with the
target host's configured values; keep them quoted so the shell treats each as a
single literal argument.

```sh
python3 scripts/verify_linux_browser_host.py --suite hybrid \
  --space "<registered-space-id>" --daemon "<daemon-socket-path>" \
  --binary work/deploy-linux-browser/linux-example-release
```

Omit `--binary` to cross-compile the current product. The verifier copies the
current example and scripts into a private guest folder, uses offline pinned
Go dependencies, and runs within a delegated cgroup. It starts and stops its own
fixture and private product service. Reports identify the binary hash and guest
folder. No persistent Linux service deployment is implied.

The validation reports record host checks and corresponding Linux race/sandbox logs. Six successful executions are checked for cgroup
limits, six namespaces, child exit and absence of monitor errors. CLI and MCP
checks use the delegated agent token to retrieve results and start additional
hybrid jobs through both command surfaces, then verify their outcomes and cleanup.

The Linux hybrid validation passed 18 checks, including two fresh UI/Go comparisons
and six successful executions with kernel receipts. The updated example also
passed the Mac hybrid lifecycle, including two fresh comparisons and actual
CLI/MCP job execution. Full Mac race tests and vet, Linux package race tests and
vet, and the real Linux sandbox suite passed. The checks covered the tested
binary and deployment behavior; deployment-specific state and identifiers are
not part of this documentation.

The full brief still requires broader app/provider and platform validation.
These results are not Windows support or production authentication evidence.
