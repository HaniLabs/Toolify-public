//go:build ignore

package main

import (
	"encoding/json"
	"testing"
	"time"
)

func forecastFixture(first, second, offset string) map[string]any {
	return map[string]any{
		"latitude": json.Number("42"), "longitude": json.Number("-71"),
		"timezone": "America/New_York", "utc_offset_seconds": json.Number(offset),
		"current":       map[string]any{"time": first + "T09:15", "temperature_2m": json.Number("48.5"), "weather_code": json.Number("0")},
		"current_units": map[string]any{"temperature_2m": "°F"},
		"daily": map[string]any{
			"time":               []any{first, second},
			"temperature_2m_max": []any{json.Number("55"), json.Number("57")},
			"temperature_2m_min": []any{json.Number("36"), json.Number("30")},
			"weather_code":       []any{json.Number("3"), json.Number("3")},
		},
		"daily_units": map[string]any{"temperature_2m_max": "°F", "temperature_2m_min": "°F"},
	}
}

func TestForecastDateUsesHostClockAndProviderOffset(t *testing.T) {
	for _, tc := range []struct {
		name, now, first, second, offset string
		want                             bool
	}{
		{"negative offset before local midnight", "2026-03-08T04:30:00Z", "2026-03-07", "2026-03-08", "-18000", true},
		{"spring DST offset after transition", "2026-03-08T07:30:00Z", "2026-03-08", "2026-03-09", "-14400", true},
		{"autumn offset before transition", "2026-11-01T05:30:00Z", "2026-11-01", "2026-11-02", "-14400", true},
		{"autumn offset after transition", "2026-11-01T06:30:00Z", "2026-11-01", "2026-11-02", "-18000", true},
		{"positive offset crosses midnight", "2026-10-27T18:30:00Z", "2026-10-28", "2026-10-29", "20700", true},
		{"yesterday rejected", "2026-10-28T18:30:00Z", "2026-10-27", "2026-10-28", "0", false},
		{"tomorrow rejected", "2026-10-28T18:30:00Z", "2026-10-29", "2026-10-30", "0", false},
		{"bad following day rejected", "2026-10-28T18:30:00Z", "2026-10-28", "2026-10-30", "0", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now, err := time.Parse(time.RFC3339, tc.now)
			if err != nil {
				t.Fatal(err)
			}
			err = validateForecast(forecastFixture(tc.first, tc.second, tc.offset), now)
			if (err == nil) != tc.want {
				t.Fatalf("got error %v, want success %v", err, tc.want)
			}
		})
	}
}

func TestForecastRequiresBoundedIntegerProviderOffset(t *testing.T) {
	now := time.Date(2026, 10, 28, 12, 0, 0, 0, time.UTC)
	for _, value := range []any{nil, "0", json.Number("0.5"), json.Number("50401"), json.Number("-50401")} {
		data := forecastFixture("2026-10-28", "2026-10-29", "0")
		data["utc_offset_seconds"] = value
		if err := validateForecast(data, now); err == nil {
			t.Fatalf("accepted invalid offset %v", value)
		}
	}
	data := forecastFixture("2026-10-28", "2026-10-29", "0")
	delete(data, "utc_offset_seconds")
	if err := validateForecast(data, now); err == nil {
		t.Fatal("accepted missing offset")
	}
	// The name is provider data. The sandbox has no independently checked
	// IANA database; only the supplied, bounded offset drives the date check.
	data = forecastFixture("2026-10-28", "2026-10-29", "0")
	data["timezone"] = "Unknown/Example"
	if err := validateForecast(data, now); err != nil {
		t.Fatalf("unexpected timezone-name lookup: %v", err)
	}
	data["current"].(map[string]any)["time"] = "2026-10-28Tbad"
	if err := validateForecast(data, now); err == nil {
		t.Fatal("accepted invalid current time")
	}
	data["current"].(map[string]any)["time"] = "2026-10-28T09:15:00"
	if err := validateForecast(data, now); err != nil {
		t.Fatalf("valid second-resolution time refused: %v", err)
	}
}
