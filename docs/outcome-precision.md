# Exact JSON outcome comparisons

Workflow comparisons use decimal coefficients and arbitrary-size decimal exponents, without conversion to `float64`. `0.1` differs from `0.10000000000000001`, and adjacent integers beyond 2^53 remain distinct. Equivalent numeric spellings (`1`, `1.0`, `1e0`, and signed zero) compare mathematically; object ordering is ignored, array order and JSON types are preserved.

The shared bounded parser rejects duplicate object members, trailing values, invalid UTF-8, unpaired escaped UTF-16 surrogates, values over 1 MiB, nesting beyond 16, and more than 16,384 value nodes. Valid surrogate pairs and literal escaped backslashes remain supported. Comparison additionally bounds each numeric token to 1,024 bytes. Exponents stay compact; the comparator never allocates a coefficient expanded by an exponent. Typed contracts retain their separately documented narrower numeric constraints. HTTP, CLI and MCP request envelopes reject invalid UTF-8, unpaired surrogates and duplicate members before decoding.

Cua structured tool results and nested JSON-object text being decoded as a
result also refuse malformed Unicode before Go's JSON decoder can substitute
a replacement character. Non-JSON plain-text content is still skipped when
looking for a structured result; a malformed JSON object is not silently
replaced with a later result. Saved-code broker request bodies receive the same
Unicode check under their existing 16 KiB limit. These checks do not constitute
a comprehensive review of every external-data boundary.

Comparison keys are internal. Execution payloads, protected evidence and saved output keep their original numeric tokens. Public evidence redaction preserves number tokens while removing sensitive fields from embedded JSON text and typed structures. The same comparison is used for HTTP validation, coordinator-recorded results, release sealing, platform outcome helpers and distinct validation inputs. Legacy workflows without schemas receive the bounded unambiguous input/output checks too. The comparison change does not retroactively re-observe existing records; sealing checks stored expected/actual values with the new rules.

Rejecting unpaired surrogates is a compatibility change: older stored values
that used such escapes, previously decoded as the replacement character, can
now be refused during comparison or release sealing. An audit reader using the
shared parser can also refuse a historical malformed entry. On coordinator
startup, after acquiring the state-directory lock, malformed `state.json` string
encoding is refused before evidence initialization, recovery or startup save.
The original state bytes remain unchanged and the lock is released. A normal
startup with valid state still performs its usual recovery and state save; this
is not a promise that every state file is always opened read-only. Inspect and
preserve private records and backups, then regenerate or revalidate affected
workflows before relying on them. Saved workflow `version.json` files with
malformed string encoding are also refused before decoding, so build, validation
and sealing cannot silently normalize and rewrite that metadata. Malformed
historical evidence and audit records are not automatically rewritten by these
checks.

Browser task completion now uses the protected Cua artifact, exact target and allowed page, current snapshot, and a unique visible main-frame JSON result or the configured text projection. The old decoded summary-tree fallback was removed because it could discard numeric precision and did not establish the same visibility and target constraints.

Verification uses unit boundary cases, independent rational-arithmetic checks, actual sandboxed Go, and `scripts/verify_outcome_precision.py`. The latter owns a local HTTP fixture that displays raw response text, captures fresh Cua results, and compares two authored workflows: one preserves the decimal, the other converts it through binary floating point. It also checks task completion, promotion, normal execution and restart. This controlled fixture does not establish production-provider correctness or independent native/remote platform execution.

The first browser attempts exposed a null-name assumption in the verifier and then numeric rounding in public evidence redaction. The verifier now skips unnamed nodes, and the redactor uses numeric tokens rather than floats when reparsing JSON text. Protected raw Cua text had retained the exact value throughout.

A negative-task harness attempt canceled its browser before orderly capture shutdown. Driver reported `signal: killed`, so the coordinator retained an unresolved-cleanup guard and correctly refused another capture in that private account. The outcome verifier now stops that rejected task's capture explicitly before canceling the task. It does not claim cancellation-cleanup recovery coverage; the failed attempt's private evidence is retained.

The subsequent browser-cancellation milestone fixes orderly cancellation for both direct and Spaces browsers, with explicit bounded forced termination and retained uncertainty. The exact-output regression passed again on that release; see browser-cancellation.md and outputs/browser-cancellation-summary.json. The earlier failed-attempt evidence remains historical.
