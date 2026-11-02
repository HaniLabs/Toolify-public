# Remaining feature requests

Assessment date: 2026-10-23. Implementation baseline: an earlier development snapshot; revalidate against the selected release candidate.

This backlog maps the remaining requirements to actionable feature requests. It supersedes stale blanket gaps in chronological milestone records, while retaining those records as historical evidence. Current Linux browser, native and hybrid execution, physical Android battery reads, scoped-cookie recovery, typed contracts and version promotion are already implemented within their documented boundaries.

The [requirements snapshot](../project-brief.md) defines the intended product. P1 means core completion or safe operation; P2 means breadth, usability or repeatability; P3 means an explicitly later extension. Priorities do not imply estimated effort. External access and hardware are validation prerequisites, not reasons to stop independent implementation.

| Request | Priority | Work type |
|---|---|---|
| [Complete approved Keyvault login and verified Go credential handoff](01-keyvault-login.md) | P1 | Implementation and real-provider validation |
| [Validate production account identity, session persistence and credential recovery](02-provider-auth.md) | P1 | Implementation and provider interoperability |
| [Add verified native and Android account isolation and sign-in recovery](03-native-account-isolation.md) | P1 | Implementation and real-app validation |
| [Implement Windows browser and native workflow runtime with containment](04-windows-runtime.md) | P1 | Platform implementation and hardware validation |
| [Expand real application operations and protected outcome evaluators](05-real-app-workflows.md) | P1 | Implementation and application interoperability |
| [Support approved production and native operations with outcome reconciliation](06-consequential-operations.md) | P1 | Implementation and provider validation |
| [Validate remote physical Android hosting and device interruption recovery](07-remote-physical-android.md) | P1 | Real-host validation with required implementation fixes |
| [Add browser proxy routing, supported VPN routes and portable environment settings](08-environment-routing.md) | P2 | Implementation and platform validation |
| [Extend browser evidence to additional contexts and streaming transports](09-browser-evidence.md) | P2 | Collector implementation and runtime validation |
| [Expand native and Android process, IPC and instrumentation evidence](10-native-evidence.md) | P2 | Collector implementation and platform validation |
| [Extend device and native network discovery beyond controlled cleartext HTTP](11-network-discovery.md) | P2 | Collector and operation-discovery implementation |
| [Enforce aggregate account and browser/helper resource budgets](12-resource-budgets.md) | P1 | Runtime implementation and stress validation |
| [Make execution audit coverage crash-aware and storage-bounded](13-audit-durability.md) | P1 | Durability and operations implementation |
| [Scale evidence indexing and complete protected export and retention workflows](14-evidence-lifecycle.md) | P2 | Storage and product implementation |
| [Complete agent discovery and repair handoff with operator lifecycle controls](15-agent-operator-flow.md) | P2 | Product integration and end-to-end validation |
| [Finish persistent Linux deployment, portability and capability validation](16-linux-deployment.md) | P1 | Deployment implementation and real-runtime validation |
| [Publish reproducible installation, platform checks and release evidence](17-release-readiness.md) | P2 | Packaging and verification infrastructure |
| [Extend Bench evidence navigation with live updates and protected attachments](18-bench-viewer.md) | P3 | Later viewer extension and upstream coordination |

## Completion rules

- Close a request only against its acceptance criteria and measured candidate evidence; mark unavailable environments/providers as unverified.
- Keep Cua as the interaction/recording dependency and this program as the owner of accounts, evidence, Go execution and outcomes.
- Universal internal visibility, every app/provider, undetectability, a deterministic trace-to-code compiler, distributed coordination and external key custody are not implied completion gates.
- Do not publish credentials, private runtime state, browser profiles, device data or raw local verification artifacts.
- Platform packaging can ship incrementally with explicit capability reports; do not advertise unavailable platforms as supported.

## Feature request documents

The table above is the remaining requirements roadmap. Each request links to its detailed scope and acceptance criteria below.

- [Complete approved Keyvault login and verified Go credential handoff](01-keyvault-login.md)
- [Validate production account identity, session persistence and credential recovery](02-provider-auth.md)
- [Add verified native and Android account isolation and sign-in recovery](03-native-account-isolation.md)
- [Implement Windows browser and native workflow runtime with containment](04-windows-runtime.md)
- [Expand real application operations and protected outcome evaluators](05-real-app-workflows.md)
- [Support approved production and native operations with outcome reconciliation](06-consequential-operations.md)
- [Validate remote physical Android hosting and device interruption recovery](07-remote-physical-android.md)
- [Add browser proxy routing, supported VPN routes and portable environment settings](08-environment-routing.md)
- [Extend browser evidence to additional contexts and streaming transports](09-browser-evidence.md)
- [Expand native and Android process, IPC and instrumentation evidence](10-native-evidence.md)
- [Extend device and native network discovery beyond controlled cleartext HTTP](11-network-discovery.md)
- [Enforce aggregate account and browser/helper resource budgets](12-resource-budgets.md)
- [Make execution audit coverage crash-aware and storage-bounded](13-audit-durability.md)
- [Scale evidence indexing and complete protected export and retention workflows](14-evidence-lifecycle.md)
- [Complete agent discovery and repair handoff with operator lifecycle controls](15-agent-operator-flow.md)
- [Finish persistent Linux deployment, portability and capability validation](16-linux-deployment.md)
- [Publish reproducible installation, platform checks and release evidence](17-release-readiness.md)
- [Extend Bench evidence navigation with live updates and protected attachments](18-bench-viewer.md)
