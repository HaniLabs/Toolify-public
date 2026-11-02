# CNN search example

`agent-prompt.md` describes discovery and independent validation. `broker.go` is
agent-authored source for an owner-configured fixed, read-only broker rule; it is
not an admitted or validated Toolify workflow merely because the source exists.
The intended result is the first five CNN Stories search results in CNN's Newest
order. Results can include CNN Underscored; this is not a verified
publication-time feed and the provider may change its behavior.

The leading `//go:build ignore` line in `broker.go` keeps this standalone
`main` program out of the repository's package build. Remove that line and its
following blank line before submitting the source to `workflow.create`;
otherwise Toolify's directory-based build excludes the file.

A new installation must independently configure an account and broker rule,
discover the source, build the workflow, validate its output against fresh
protected observations and promote a version before running it. See
[structural link outcomes](../../docs/link-outcomes.md) for the controlled
fixture and the limits of DOM order, completeness and visual evidence.

Account configuration, selected workflows and private state are not included in
the repository. For an agent or third-party client, use a scoped principal token
with only the permissions it needs rather than sharing owner authority. The
standalone HTTP examples do not establish that a workflow is available or
validated in another installation.

## Run a promoted workflow

[`run_saved.py`](run_saved.py) submits an empty-input `workflow.run`, polls the
returned job with `job.get`, and prints the completed output. It requires an
account and workflow already configured in the local Toolify installation; the
workflow must have a validated version promoted for that account. It does not
discover, validate, or promote a workflow. This repository does not include a
configured account, saved workflow, token, or evidence that this runner has
completed a live run.

Pass every installation-specific value explicitly, replacing each quoted
placeholder with a value from your own installation. The URL must use a literal
loopback IP address and an explicit port. The token file is read but never
printed; prefer a narrowly scoped principal token with `workflow.run` and
`job.get` permissions. Restrict the token file so only your user can read it
(for example, `chmod 600 /path/to/token-file` on macOS or Linux).

```sh
python3 examples/cnn-first-five/run_saved.py \
  --url 'http://127.0.0.1:<port>' \
  --token-file '/path/to/token-file' \
  --account '<configured-account>' \
  --workflow '<promoted-workflow>' \
  --timeout 300
```

`--timeout` sets a polling deadline in seconds (default 300, maximum 3600).
The command exits nonzero for a failed job or an expired polling deadline. HTTP
requests use socket inactivity timeouts; a slow response that keeps sending
data can last beyond the polling deadline because those timeouts are not total
response deadlines. Requests are restricted to the specified loopback endpoint
and do not follow redirects.
