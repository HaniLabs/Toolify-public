# Toolify contributor instructions

The [project brief](docs/project-brief.md) defines the intended scope. The [support matrix](docs/support.md), [status record](docs/status.md) and [feature requests](docs/feature-requests/README.md) distinguish implemented behavior from unfinished work. Passing a controlled slice does not complete the whole project.

- Keep Cua as an external, pinned dependency. Any separate Cua source checkout is read-only unless the user explicitly authorizes work there.
- Cua owns interaction; Toolify owns accounts, evidence, Go compilation/execution, validation and recovery. Do not create another GUI framework or a deterministic trace-to-Go compiler.
- Agents author Go from evidence. Preserve observed/inferred/verified provenance and exact platform/runtime coverage.
- Unavailable capabilities must refuse clearly, never succeed through stubs or weaker silent fallbacks.
- Keep credentials, `.state/`, downloaded dependencies, private evidence and transient files out of Git. Local verification outputs belong in ignored `outputs/`.
- Preserve active environments, saved workflows, evidence and unrelated host applications when testing or cleaning up.
- Follow [CONTRIBUTING.md](CONTRIBUTING.md). Run `make check` for code changes and the relevant actual integration verifier when changing an adapter or runtime lifecycle. Use `GO=/path/to/go` when needed.
- Real Cua/Go regression: start a test-owned service and the controlled catalog fixture, then run `scripts/verify_fixture.py --broker --auth` using the pinned Python environment. This harness uses previously agent-authored source; it is not the general authoring system.
- Keep documented capability limits truthful. Synthetic, skipped, canceled and unavailable tests are not real-platform verification.
