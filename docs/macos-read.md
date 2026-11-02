# Saved macOS accessibility reads

A `macos-native` environment can grant saved Go workflows read access to declared accessibility fields through `desktop_policy`. This mode uses Cua snapshots of one exact, already open application window. It does not require a search input, button, or displayed JSON result. The existing input/button `macos_policy` and application-API `appleevent_policy` remain separate, mutually exclusive choices.

For a disposable TextEdit document, the owner configuration is:

```json
{
  "id": "textedit",
  "kind": "macos-native",
  "macos": {
    "bundle_id": "com.apple.TextEdit",
    "window_title": "Toolify Read Check.txt"
  },
  "desktop_policy": {
    "max_calls": 1,
    "fields": [
      {"key": "body", "name": "", "role": "AXTextArea", "match": "unique-role"},
      {"key": "title", "name": "Toolify Read Check.txt", "role": "AXWindow", "attribute": "label"}
    ]
  }
}
```

Omitted `match` requires an exact name and role. Explicit `unique-role` requires an empty name and exactly one node of that role among the bound window's descendants. It never chooses the first matching node or ignores offscreen duplicates. TextEdit exposes its document contents as both the text area's label and value, so a fixed label would cease to match when the text changes.

Omitted `attribute` reads the string value; `value` and `label` may also be selected explicitly. Admitted roles are `AXTextArea`, `AXTextField`, `AXStaticText` and `AXWindow`; windows require the label attribute. Policies allow 1–16 distinct field keys/selectors and 1–16 calls. Each returned string is valid UTF-8, contains no NUL and is at most 4096 bytes; the serialized object is at most 64 KiB. These selector extensions are macOS-only. Existing Linux exact-name/value policies retain their encoding and behavior.

Create an interactive, Cua-transport, read-only workflow with the single operation `desktop.read`. Grant that operation under the account's `interactive_operations`, alongside the necessary workflow API permissions. `workflow.create` and `workflow.validate` also require protected artifact access. The version binds the environment, exact application/window and full immutable policy. Authentication is unavailable for this shared host application mode.

The operation accepts only `{"fields":["body","title"]}`: callers choose configured keys, never selectors, attributes, arbitrary targets or UI actions. Duplicate/undeclared keys and malformed arguments fail before a snapshot is requested. Go receives an object of string fields. Its final output must equal the last attested read and a second, independently captured observation. Changing text during execution fails comparison instead of returning an unverified value.

Discovery requires a completed capture with a protected final snapshot that resolves every policy field. Validation requires 2–20 distinct inputs and separate, completed post-version captures, each distinct from discovery and no older than 15 minutes. Expected values must equal the selected fields in that protected evidence. Each comparison owns a fresh Cua session, requires the same process/window identity as its reference and closes before promotion. The TextEdit verifier uses body-only, title-only and combined-field inputs. These establish subset selection, not three independent application states.

Execution retains the existing native desktop lease, capture/action limits, workflow reservation, cancellation/revocation and durable cleanup checks. A saved read workflow has no edit operation. The general capture editor also retains its stricter enabled-control requirement: TextEdit's text area omits that flag, so the public product edit path refuses it. The verification harness uses a separate Cua setup session to change only the generated document between completed product captures. It then checks the changed content through the product and restores the original text.

## Verification and reproduction

`examples/macosread/workflow.go` was agent-authored from the observed TextEdit accessibility fields. `scripts/verify_macos_read.py` reuses it as a regression workload; it does not generate Go from a trace. It requires the installed signed CuaDriver 0.37.0 daemon, existing macOS permissions and the already open generated document named above, containing:

```text
Toolify native document read
Status: ready
Items: 3
```

Launch that disposable document with Cua `launch_app` in a separate TextEdit instance and end the setup session before running:

```sh
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/workflow-macos-read ./cmd/workflow
work/venv/bin/python scripts/verify_macos_read.py
WORKFLOW_TEST_GO="$PWD/work/tools/go/bin/go" GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go test -race ./...
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go vet ./...
```

The harness uses a private product state directory and restores the test document. It does not launch, save or quit TextEdit, restart the shared Cua daemon, alter the main service, or use personal documents. Reports are `outputs/macos-read-checks.json` and `outputs/macos-read-integration.txt`. Source-level policy/projection/argument tests are synthetic; the integration report identifies actual TextEdit/Cua/Go evidence separately. A generated document in the installed application is still a controlled workload, not certification of arbitrary production documents or applications.

Cua's `elements_complete:false` remains explicit. A valid screenshot and unique bounded selector do not prove the whole app is observable. Large text, ambiguous controls, canvas/OCR/list extraction, authenticated app isolation, native writes and cross-host support remain outside this read contract.
