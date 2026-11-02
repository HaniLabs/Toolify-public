# Persisted browser configuration

An immutable browser environment may include `browser_settings`. The service applies it to the exact isolated browser launched by pinned Cua Driver 0.37.0 before returning capture readiness. The same stored configuration is reapplied on every capture, including named-profile reopens and service restarts.

```json
{
  "id": "browser-tokyo",
  "kind": "browser",
  "profile": "browser-tokyo",
  "origins": ["http://127.0.0.1:7320"],
  "browser_settings": {
    "viewport": {"width": 840, "height": 600, "device_scale_factor": 2},
    "window": {"width": 1000, "height": 560},
    "timezone": "Asia/Tokyo",
    "locale": "ja-JP",
    "languages": ["ja-JP", "ja", "en"],
    "color_scheme": "dark"
  }
}
```

All six settings are optional, but an explicit settings object must contain at least one. Viewport width/height are CSS pixels; device scale must be supplied with the viewport. The viewport is desktop emulation, not mobile emulation. Native window dimensions are separate from the page viewport. Hosts can constrain window sizes; the adapter requires exact window-bounds readback and refuses capture when the requested dimensions are not applied. It does not silently change the stored configuration to match the host.

Timezone must be a recognized explicit IANA identifier. Locale is an ICU locale identifier affecting Intl formatting. It does **not** change `navigator.language`, HTTP Accept-Language, browser chrome language or the OS language. The real fixture retained `navigator.language: en-US` while Intl locale changed. Color scheme controls the page's `prefers-color-scheme` media feature. The separate `languages` setting now configures the owned page language preference and Accept-Language; see [language-preferences.md](language-preferences.md). Its fixed command leaves the user-agent override empty, with unchanged user agent and client hints verified in the controlled check. Proxy, VPN, credentials and host display configuration remain separate.

## Adapter and provenance

Cua's inspected browser_prepare interface has profile and launch authority but no settings fields. A fixed configuration adapter uses the owned PID's proven page CDP endpoint. It rechecks kernel process identity before configuration, requires a page target and obtains that target's window identifier. It has no agent-callable JavaScript, navigation or arbitrary CDP interface. Cua retains all interactive controls and outcome observations.

The adapter uses documented [Emulation commands](https://chromedevtools.github.io/devtools-protocol/tot/Emulation/) and [Browser window commands](https://chromedevtools.github.io/devtools-protocol/tot/Browser/). These protocol features are runtime dependent; rejection fails capture preparation and closes the owned session. The CDP configuration connection remains open because overrides are session scoped. Unexpected connection loss interrupts the capture. Intentional teardown does not prematurely cancel Driver while its normal close is still running.

`capture.start` evidence and the returned capture capabilities contain a settings receipt: requested values, exact protocol target ID, acknowledged commands and measured window bounds. Command acknowledgement is recorded as configuration evidence, not as page-visible outcome proof. The integration verifier obtains that independent proof through Cua semantic snapshots of an actual page and a Cua click on its observation button.

Unknown settings and nested fields are rejected through API/MCP/CLI. Viewports are bounded to 320..3840 by 240..2160 CSS pixels, scale 1..3, at most 16 megapixels. Windows are bounded to 400..3840 by 400..2160; host constraints may be narrower. Android rejects browser settings. Existing environments without this field preserve their existing behavior.

## Verification

```sh
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/workflow-browser-settings ./cmd/workflow
work/venv/bin/python scripts/verify_browser_settings.py
```

The verifier uses a private service and controlled loopback page. It configures two isolated accounts with different viewport/scale, native window sizes, timezones, Intl locales and color schemes; observes both through Cua; restarts the service; and reopens the first persistent profile. It records fresh UI outcome references, settings receipts, protected screenshots and final cleanup state in `outputs/browser-settings-checks.json`.

This proves the tested owned Chromium page on macOS. It does not establish workers, popups, other tabs, Windows/Linux behavior, arbitrary sites or persistence of emulation inside the profile itself. The product persists and reapplies configuration. A separate language verifier now covers explicit page preferences and matching broker-rule headers. Proxy/VPN routing and browser chrome/OS language remain unresolved integrations.
