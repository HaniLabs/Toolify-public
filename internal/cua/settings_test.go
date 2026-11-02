package cua

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestSettingsRejectUnsupportedOrUnboundedConfiguration(t *testing.T) {
	for _, data := range []string{
		`{}`, `{"timezone":"Local"}`, `{"timezone":"not/a/zone"}`, `{"locale":"en-US;command"}`, `{"color_scheme":"sepia"}`,
		`{"viewport":{"width":840,"height":600}}`, `{"viewport":{"width":3840,"height":2160,"device_scale_factor":3}}`,
		`{"window":{"width":100,"height":100}}`, `{"language":"fr"}`, `{"viewport":{"width":800,"height":600,"device_scale_factor":1,"mobile":true}}`,
	} {
		var settings BrowserSettings
		err := json.Unmarshal([]byte(data), &settings)
		if err == nil {
			err = settings.Validate()
		}
		if err == nil {
			t.Fatal("unsupported settings accepted", data)
		}
	}
}
func TestSettingsPreserveExactPageScopeAndAcknowledgeFixedCommands(t *testing.T) {
	settings := &BrowserSettings{Viewport: &ViewportSettings{Width: 840, Height: 600, DeviceScaleFactor: 2}, Window: &WindowSettings{Width: 900, Height: 700}, Timezone: "Asia/Tokyo", Locale: "ja-JP", ColorScheme: "dark"}
	var methods []string
	call := func(method string, params map[string]any) (json.RawMessage, error) {
		methods = append(methods, method)
		switch method {
		case "Target.getTargetInfo":
			return json.RawMessage(`{"targetInfo":{"targetId":"exact-page","type":"page"}}`), nil
		case "Browser.getWindowForTarget":
			if params["targetId"] != "exact-page" {
				t.Fatal("window not bound to page")
			}
			return json.RawMessage(`{"windowId":7}`), nil
		case "Browser.setWindowBounds", "Browser.getWindowBounds":
			if params["windowId"] != 7 {
				t.Fatal("window escaped binding")
			}
			return json.RawMessage(`{"bounds":{"width":900,"height":700,"windowState":"normal"}}`), nil
		case "Emulation.setDeviceMetricsOverride":
			if params["mobile"] != false || params["deviceScaleFactor"] != float64(2) {
				t.Fatal(params)
			}
		}
		return json.RawMessage(`{}`), nil
	}
	receipt, err := applySettings(settings, call)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(receipt.Requested, *settings) || len(receipt.Applied) != 6 || receipt.TargetID != "exact-page" {
		t.Fatal(receipt)
	}
	if !strings.Contains(receipt.Basis, "requires outcome evidence") {
		t.Fatal("acknowledgements represented as outcome proof")
	}
	for _, method := range methods {
		if method == "Runtime.evaluate" || method == "Page.navigate" {
			t.Fatal("settings attempted interaction")
		}
	}
}
func TestSettingsRefusePartialConfiguration(t *testing.T) {
	calls := 0
	_, err := applySettings(&BrowserSettings{Timezone: "Asia/Tokyo", Locale: "ja-JP"}, func(method string, _ map[string]any) (json.RawMessage, error) {
		calls++
		if method == "Target.getTargetInfo" {
			return json.RawMessage(`{"targetInfo":{"targetId":"page","type":"page"}}`), nil
		}
		return nil, errors.New("unsupported command")
	})
	if err == nil || calls != 2 {
		t.Fatal("partial settings claimed success", calls, err)
	}
}
func TestSettingsRefuseNonPageOrMalformedBinding(t *testing.T) {
	for _, raw := range []string{`{}`, `{"targetInfo":{"targetId":"worker","type":"worker"}}`, `null`} {
		_, err := applySettings(&BrowserSettings{ColorScheme: "dark"}, func(string, map[string]any) (json.RawMessage, error) { return json.RawMessage(raw), nil })
		if err == nil {
			t.Fatal("invalid page accepted", raw)
		}
	}
}

func TestLanguagesPreserveUserAgentAndUseNoPageScript(t *testing.T) {
	var commands []string
	receipt, e := applySettings(&BrowserSettings{Languages: []string{"fr-FR", "fr", "en"}}, func(method string, args map[string]any) (json.RawMessage, error) {
		commands = append(commands, method)
		if method == "Target.getTargetInfo" {
			return json.RawMessage(`{"targetInfo":{"targetId":"owned","type":"page"}}`), nil
		}
		if method != "Emulation.setUserAgentOverride" || args["userAgent"] != "" || args["acceptLanguage"] != "fr-FR,fr,en" || len(args) != 2 {
			t.Fatal("unexpected configuration", method, args)
		}
		return json.RawMessage(`{}`), nil
	})
	if e != nil || receipt.TargetID != "owned" || len(commands) != 2 {
		t.Fatal(receipt, e, commands)
	}
	for _, tags := range [][]string{{}, {"en;X=1"}, {"en", "EN"}} {
		if (&BrowserSettings{Languages: tags}).Validate() == nil {
			t.Fatal("invalid languages accepted", tags)
		}
	}
}
