//go:build ignore

// Agent-authored Open-Meteo forecast lookup. Requires the fixed read-only
// weather.forecast broker rule; coordinates must come from an identified place.
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

func decimal(s string) bool {
	s = strings.TrimPrefix(s, "-")
	parts := strings.Split(s, ".")
	if len(parts) > 2 || len(parts[0]) < 1 || len(parts[0]) > 3 || len(parts[0]) > 1 && parts[0][0] == '0' {
		return false
	}
	if len(parts) == 2 && (len(parts[1]) < 1 || len(parts[1]) > 12) {
		return false
	}
	for _, part := range parts {
		for _, c := range part {
			if c < '0' || c > '9' {
				return false
			}
		}
	}
	return true
}

func number(v any) bool {
	n, ok := v.(json.Number)
	if !ok {
		return false
	}
	f, err := n.Float64()
	return err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
}

// validateForecast compares dates with the host clock using the provider's
// reported UTC offset. It does not independently verify the timezone name,
// offset, current observation time or forecast accuracy.
func validateForecast(data map[string]any, now time.Time) error {
	if !number(data["latitude"]) || !number(data["longitude"]) {
		return errors.New("forecast has invalid coordinates")
	}
	zone, ok := data["timezone"].(string)
	if !ok || zone == "" {
		return errors.New("forecast has no timezone")
	}
	offsetNumber, ok := data["utc_offset_seconds"].(json.Number)
	if !ok {
		return errors.New("forecast has no valid UTC offset")
	}
	offset, err := offsetNumber.Int64()
	if err != nil || offset < -14*60*60 || offset > 14*60*60 {
		return errors.New("forecast has no valid UTC offset")
	}
	current, ok := data["current"].(map[string]any)
	if !ok || !number(current["temperature_2m"]) || !number(current["weather_code"]) {
		return errors.New("forecast has no current temperature or weather code")
	}
	currentTime, ok := current["time"].(string)
	if !ok || len(currentTime) < 10 {
		return errors.New("forecast has no current time")
	}
	currentDateTime, err := time.Parse("2006-01-02T15:04", currentTime)
	if err != nil {
		currentDateTime, err = time.Parse("2006-01-02T15:04:05", currentTime)
	}
	if err != nil {
		return errors.New("forecast has invalid current time")
	}
	units, ok := data["current_units"].(map[string]any)
	if !ok || units["temperature_2m"] != "°F" {
		return errors.New("unexpected current temperature units")
	}
	daily, ok := data["daily"].(map[string]any)
	if !ok {
		return errors.New("forecast has no daily data")
	}
	dates, ok := daily["time"].([]any)
	if !ok || len(dates) != 2 {
		return errors.New("forecast must have two daily dates")
	}
	first, ok := dates[0].(string)
	if !ok {
		return errors.New("invalid forecast date")
	}
	second, ok := dates[1].(string)
	if !ok {
		return errors.New("invalid forecast date")
	}
	today := now.UTC().Add(time.Duration(offset) * time.Second).Format("2006-01-02")
	firstDate, err := time.Parse("2006-01-02", first)
	if err != nil || first != today || second != firstDate.AddDate(0, 0, 1).Format("2006-01-02") || currentDateTime.Format("2006-01-02") != first {
		return errors.New("forecast does not contain current day and tomorrow")
	}
	for _, key := range []string{"temperature_2m_max", "temperature_2m_min", "weather_code"} {
		values, ok := daily[key].([]any)
		if !ok || len(values) != 2 || !number(values[0]) || !number(values[1]) {
			return fmt.Errorf("forecast has invalid daily %s", key)
		}
	}
	dailyUnits, ok := data["daily_units"].(map[string]any)
	if !ok || dailyUnits["temperature_2m_max"] != "°F" || dailyUnits["temperature_2m_min"] != "°F" {
		return errors.New("unexpected daily temperature units")
	}
	return nil
}

func run() error {
	var in struct {
		Latitude  string `json:"latitude"`
		Longitude string `json:"longitude"`
	}
	d := json.NewDecoder(io.LimitReader(os.Stdin, 8193))
	d.DisallowUnknownFields()
	if err := d.Decode(&in); err != nil {
		return err
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return errors.New("input must be one JSON object")
	}
	if !decimal(in.Latitude) || !decimal(in.Longitude) {
		return errors.New("latitude and longitude must be bounded decimal strings")
	}
	lat, e1 := strconv.ParseFloat(in.Latitude, 64)
	lon, e2 := strconv.ParseFloat(in.Longitude, 64)
	if e1 != nil || e2 != nil || math.IsNaN(lat) || math.IsNaN(lon) || lat < -90 || lat > 90 || lon < -180 || lon > 180 {
		return errors.New("coordinates out of range")
	}
	query := map[string]string{"latitude": in.Latitude, "longitude": in.Longitude, "current": "temperature_2m,weather_code", "daily": "temperature_2m_max,temperature_2m_min,weather_code", "timezone": "auto", "forecast_days": "2", "temperature_unit": "fahrenheit"}
	payload, err := json.Marshal(map[string]any{"operation": "weather.forecast", "query": query})
	if err != nil {
		return err
	}
	req, err := http.NewRequest("POST", os.Getenv("WORKFLOW_BROKER_URL")+"/v1/request", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+os.Getenv("WORKFLOW_BROKER_TOKEN"))
	req.Header.Set("Content-Type", "application/json")
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if socket := os.Getenv("WORKFLOW_BROKER_SOCKET"); socket != "" {
		transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		}
	}
	client := &http.Client{Transport: transport, Timeout: 15 * time.Second}
	response, err := client.Do(req)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("broker refused forecast: HTTP %d", response.StatusCode)
	}
	var envelope struct {
		Status int    `json:"status"`
		Body   string `json:"body_base64"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 2<<20)).Decode(&envelope); err != nil {
		return err
	}
	if envelope.Status != http.StatusOK {
		return fmt.Errorf("forecast returned HTTP %d", envelope.Status)
	}
	raw, err := base64.StdEncoding.DecodeString(envelope.Body)
	if err != nil {
		return err
	}
	var data map[string]any
	j := json.NewDecoder(bytes.NewReader(raw))
	j.UseNumber()
	if err := j.Decode(&data); err != nil {
		return err
	}
	if err := j.Decode(new(any)); err != io.EOF {
		return errors.New("forecast response has trailing JSON")
	}
	keys := []string{"latitude", "longitude", "timezone", "current", "current_units", "daily", "daily_units"}
	result := make(map[string]any, len(keys))
	for _, key := range keys {
		value, ok := data[key]
		if !ok || value == nil {
			return fmt.Errorf("forecast is missing %s", key)
		}
		result[key] = value
	}
	if err := validateForecast(data, time.Now()); err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
