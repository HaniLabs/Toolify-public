# Workflow examples

These programs are previously agent-authored examples and regression inputs. They are not a source generator and are not automatically trusted because they compile. The coordinator must admit, build and validate a version against fresh protected UI evidence before routine execution.

| Examples | Contract and guide |
|---|---|
| `catalog`, `brokercatalog`, `authcatalog`, `scopedcookies` | Controlled catalog HTTP reads, fixed brokers and account handoff; [browser walkthrough](../README.md#try-the-controlled-browser-workflow), [scoped cookies](../docs/scoped-browser-cookies.md) |
| `interactivecatalog`, `hybridcatalog` | Declared Cua controls and combined Cua/HTTP; [interactive](../docs/interactive-runtime.md), [hybrid](../docs/hybrid-runtime.md) |
| `textcatalog`, `textcataloghttp`, `listcatalog`, `listcataloghttp`, `precision` | Typed scalar/list outcomes and numeric precision; [text outcomes](../docs/text-outcomes.md), [precision](../docs/outcome-precision.md) |
| `lookupchain`, `languagecatalog`, `websocketcatalog` | Fresh prerequisites, language settings and stream evidence; [discovery](../docs/operation-discovery.md), [language](../docs/language-preferences.md), [WebSockets](../docs/websocket-capture.md) |
| `publicrates` | One unauthenticated public HTTPS integration; [public HTTPS](../docs/public-https.md) |
| `jsonprojection`, `open-meteo` | Protected JSON projections with a controlled loopback fixture and two-step weather sources; [weather guide](open-meteo/README.md) |
| `compositefixture`, `bestbuy-fulfillment` | Input-bound browser JSON projections and a Best Buy fulfillment demo; direct Cua on macOS only; [Best Buy guide](bestbuy-fulfillment/README.md) |
| `linkcatalog`, `cnn-first-five` | Structural link observation and repeated fixed-input validation; [link outcomes](../docs/link-outcomes.md), [CNN example](cnn-first-five/README.md) |
| `transactions` | Owned fake reservation with explicit approval and receipt reconciliation; [transactions](../docs/transactions.md) |
| `macos`, `macostext`, `macosread`, `macosappleevents` | Bounded native UI reads and declared Apple Events; [macOS workflows](../docs/macos-workflows.md), [TextEdit](../docs/macos-read.md), [Apple Events](../docs/macos-appleevent-workflows.md) |
| `linuxfields`, `linuxdbus` | Accessibility fields and declared D-Bus calls; [Linux workflows](../docs/linux-workflows.md), [D-Bus](../docs/linux-dbus-operations.md) |
| `androidbattery`, `androidcatalog`, `androidhttp`, `androidhttpchain` | Settings battery, owned app UI and selected HTTP discovery; [Android workflows](../docs/android-workflows.md), [Android HTTP](../docs/android-http-workflows.md) |

Each platform guide describes its required fixture, service configuration, verifier and limits. Android/native fixtures require explicitly configured runtimes or devices. Never substitute a personal profile, private account or irreversible transaction for an owned fixture just to run an example.
