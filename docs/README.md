# Documentation

Start with the [README](../README.md), [contributor guide](../CONTRIBUTING.md) and [support matrix](support.md). The product is experimental. Historical verification reports under ignored `outputs/` stay local; source and reproducible guides are tracked here.

The [feature-request backlog](feature-requests/README.md) tracks unfinished work. Later milestone evidence supersedes older limitations in chronological documents.

## Get started

- [Supported capabilities](support.md)
- [Architecture](architecture.md)
- [Product interfaces](api.md)
- [Local operator console](console.md)
- [Open-source readiness](open-source-readiness.md)

## Accounts and recovery

- [Browser account setup](account-onboarding.md)
- [Account permissions in the console](account-permissions.md)
- [Managed app and agent tokens](managed-tokens.md)
- [Live owner credential rotation](owner-token-rotation.md)
- [Owner-imported bearer credentials](bearer-credentials.md)
- [Scoped browser-cookie handoff](scoped-browser-cookies.md)
- [Cua Keyvault readiness](keyvault-readiness.md)
- [Exact-browser Keyvault login coordination](keyvault-login-coordination.md)
- [Named browser profile persistence](profile-persistence.md)
- [Browser cleanup recovery](browser-recovery.md)
- [Browser cancellation and bounded cleanup](browser-cancellation.md)

## Author and run workflows

- [Typed workflow contracts](workflow-contracts.md)
- [Validated workflow releases](workflow-releases.md)
- [Read-only HTTP authority broker](http-broker.md)
- [Public HTTPS workflow verification](public-https.md)
- [Interactive Go runtime and product integration](interactive-runtime.md)
- [Hybrid Cua and HTTP workflows](hybrid-runtime.md)
- [Application API runtime foundation](application-runtime.md)
- [Controlled write approval and reconciliation](transactions.md)
- [Protected outcomes from ordinary browser text](text-outcomes.md)
- [Structural browser link outcomes](link-outcomes.md)
- [Input-bound projected JSON outcomes](json-outcomes.md)
- [Exact JSON outcome comparisons](outcome-precision.md)
- [Service-wide workflow execution admission](execution-admission.md)
- [Saved Go process resource budgets](execution-resources.md)
- [Saved Go resident-memory budgets](memory-budgets.md)

## Platform guides

- [Linux host desktop discovery and saved workflows](linux-host.md)
- [Linux host browser discovery and saved Go](linux-browser.md)
- [Linux hybrid Cua and HTTP execution](linux-hybrid.md)
- [Saved Go reads from a Linux desktop](linux-workflows.md)
- [Linux D-Bus application API workflows](linux-dbus-operations.md)
- [Linux saved-code execution](linux-execution-sandbox.md)
- [Linux Space cleanup after interruption](linux-recovery.md)
- [Linux Space runtime readiness](space-readiness.md)
- [Native macOS Cua adapter](macos-native.md)
- [Account-scoped macOS native capture](macos-capture.md)
- [Saved macOS interactive Go workflows](macos-workflows.md)
- [Saved macOS accessibility reads](macos-read.md)
- [Declared macOS application-API workflows](macos-appleevent-workflows.md)
- [Local Android adapter check](android-local.md)
- [APK provisioning and persistent owned Android apps](android-apps.md)
- [Android capture through the program](android-capture.md)
- [Saved Android interactive Go workflows](android-workflows.md)
- [Android discovery to HTTP-only Go](android-http-workflows.md)
- [Experimental existing USB device adapter](android-usb.md)
- [Android display readiness and physical-device check](android-readiness.md)
- [Account-scoped remote Android capture](android-remote-capture.md)

## Evidence, network and storage

- [Indexed evidence queries with capture context](evidence-search.md)
- [Evidence-linked operation discovery](operation-discovery.md)
- [Protected proxy operation discovery](network-operation-discovery.md)
- [Dedicated worker evidence](worker-capture.md)
- [WebSocket evidence](websocket-capture.md)
- [Server-sent event evidence](eventsource-capture.md)
- [Native macOS application and helper process evidence](native-process-capture.md)
- [macOS unified logs, activities and signposts](macos-logs.md)
- [Linux session D-Bus evidence](linux-dbus.md)
- [Bounded Android Perfetto evidence](android-perfetto.md)
- [Android process log collector](android-stream.md)
- [Decoded HTTP collector integration](http-capture.md)
- [Selected Go HTTP routing](http-proxy-routing.md)
- [Owned Android HTTP proxy preference](android-proxy.md)
- [Persisted browser configuration](browser-settings.md)
- [Persisted page and HTTP language preferences](language-preferences.md)
- [Evidence encryption key rotation](storage-key-rotation.md)
- [Completion audit access and write health](audit.md)

## Releases

- [Release policy, source packaging and upgrade/rollback](releases.md)
- [Release readiness gates](open-source-readiness.md)
- [Changelog](../CHANGELOG.md)

## Requirements and dependencies

- [Project requirements snapshot](project-brief.md)
- [Implementation status](status.md)
- [Integration requirements and measured boundaries](integration-gaps.md)
- [Dependency and reuse record](dependencies.md)

## Additional adapter and diagnostic references

- [Android attached transport](android-attached-transport.md): standalone transport evidence. The [experimental USB adapter](android-usb.md) adds product integration; see [Android readiness](android-readiness.md) for the physical-device result and its limits.
- [Selected Android helper-process logs](android-helpers.md)
- [Android device-host inventory](android-host.md)
- [Android text, keys and scrolling](android-input.md)
- [Android cleanup recovery](android-recovery.md)
- [Internal remote Android control transport](android-remote-control.md)
- [Authenticated Android host inventory](android-remote-host.md)
- [Owned Chrome clone cleanup](chrome-clone-shutdown.md)
- [Local Linux Cua Space](cua-spaces-linux.md)
- [Read-only host readiness](host-check.md)
- [Owned-browser process evidence on macOS](host-process-capture.md)
- [macOS Apple Event application-API transport](macos-appleevents.md)
- [macOS native session recovery](macos-native-recovery.md)
- [Durable macOS discovery tasks](macos-tasks.md)
- [Spaces-owned browser capture](spaces-browser-binding.md)
