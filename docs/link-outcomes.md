# Structural browser link outcomes

An owner may opt a browser environment into a bounded `link_outcome` for a read-only HTTP broker workflow. It selects the first 1–20 rendered headline nodes in DOM order using an exact attribute name and value, and associates each with the URL of its enclosing same-origin link. The fixed policy includes the exact page URL, including its query string. It is immutable with the environment and does not authorize browser interaction, arbitrary script execution, authentication, or writes.

The workflow does not use Toolify authentication handoff. That does not prove
the browser page was anonymous: an owner-configured persistent profile may
already contain a site session. Use a fresh profile when an anonymous
observation is required, and do not infer identity from this outcome policy.

The owner or an agent with `capture.action` and `evidence.artifact` can call `browser_links` with empty arguments during an independent standalone capture on that page. Toolify observes the bound Cua page and obtains a bounded Chrome DevTools DOM snapshot from the same owned target. The snapshot is encrypted as protected evidence; the result is an ordered array of `{headline,url}`. Duplicate links, malformed or oversized snapshots, wrong pages and too few selected entries are refused. It invalidates prior Cua reference authority. This observation is **structural DOM evidence**: layout boxes and computed styles do not establish viewport visibility, visual order, absence of overlays, actual navigation, or truth of site content. Agent authors must inspect the UI independently and select a policy that corresponds to their task.

Snapshots containing invalid UTF-8 or unpaired escaped UTF-16 surrogates are
refused before projection rather than silently changed to replacement
characters. Previously captured protected snapshots are not rewritten; an old
snapshot containing malformed Unicode may now fail reprojection and require a
fresh capture and validation.

For an unauthenticated, read-only HTTP broker workflow in such an environment, validation compares output with at least two fresh completed link observations from distinct capture runs, each started after workflow creation and distinct from discovery. All cases use the same input. Each protected snapshot is reprojected against the immutable policy and checked against the caller's expected object; then the sandboxed Go program runs against the configured HTTP broker and must return an exact JSON match. Snapshot evidence expires after 15 minutes for validation. The version records `repeated_capture` validation. This validates the extraction against those structural observations, not that the source stays unchanged or that any future result was visually confirmed. Routine runs use the saved Go program, not the browser or model.

Each validation execution and routine run must complete at least one authorized
broker GET with a successful response. The endpoint may differ from the observed
page: it is an owner-declared rule within the workflow's allowed origins. A
successful GET does **not** prove that the program used its response to produce
the output, that the endpoint corresponds to the observed page, or that a future
output is current. Review the agent-authored source and its endpoint when those
properties matter. Existing repeated-capture versions without successful broker
audit records must be independently revalidated before sealing; previously
selected versions also refuse any run that does not make a successful GET. An
already sealed version with missing or failed broker audit cannot be revalidated
in place or newly selected for rollback: create, build and validate a new version
instead. Plan for this compatibility change before upgrading an installation;
an already selected version can run only if each new execution meets the check.

The owner must explicitly declare the attribute and page appropriate to the observed UI; no deterministic trace-to-code compiler is involved. A site can change its DOM or its results between captures and execution; failures require fresh discovery and validation, not silent fallback. Full snapshots have a 4 MiB bound and a larger page can fail closed. The currently tested public CNN example uses `data-editable=headline`, the Stories/Newest search page, and a 64 KiB fixed GET broker rule; CNN's index may include CNN Underscored and the sort is CNN's definition of Newest, not a proven publication-time ordering.

Run the isolated controlled Cua/Go regression with `scripts/verify_link_outcomes.py` after building the service at `work/workflow-link-outcomes`. It checks fresh repeated captures, forged values and order, reused evidence, refusal of a constant-output program with no broker read, duplicate links, release, and execution. Its loopback results are not proof for a public site or a different platform.
