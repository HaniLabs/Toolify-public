// Agent-authored after real Cua observations of Frankfurter v2 historical rates.
// The host owns the public HTTPS destination, DNS/TLS checks and one-call budget.
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"time"
)

type input struct {
	Base  string `json:"base"`
	Quote string `json:"quote"`
	Date  string `json:"date"`
}
type rate struct {
	Date  string      `json:"date"`
	Base  string      `json:"base"`
	Quote string      `json:"quote"`
	Rate  json.Number `json:"rate"`
}

func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
func run() error {
	var in input
	decoder := json.NewDecoder(io.LimitReader(os.Stdin, 4097))
	decoder.DisallowUnknownFields()
	if e := decoder.Decode(&in); e != nil {
		return errors.New("invalid rates input")
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		return errors.New("trailing input")
	}
	date, e := time.Parse("2006-01-02", in.Date)
	if !currency(in.Base) || !currency(in.Quote) || in.Base == in.Quote || e != nil || date.Format("2006-01-02") != in.Date {
		return errors.New("requires distinct uppercase currency codes and a calendar date")
	}
	payload, _ := json.Marshal(map[string]any{"operation": "rates.history", "query": map[string]string{"base": in.Base, "quotes": in.Quote, "date": in.Date}})
	req, e := http.NewRequest("POST", os.Getenv("WORKFLOW_BROKER_URL")+"/v1/request", bytes.NewReader(payload))
	if e != nil {
		return e
	}
	req.Header.Set("Authorization", "Bearer "+os.Getenv("WORKFLOW_BROKER_TOKEN"))
	response, e := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	if e != nil {
		return errors.New("rates broker unavailable")
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return fmt.Errorf("rates broker refused: HTTP %d", response.StatusCode)
	}
	var result struct {
		Status int    `json:"status"`
		Body   string `json:"body_base64"`
	}
	if e = json.NewDecoder(io.LimitReader(response.Body, 32768)).Decode(&result); e != nil {
		return errors.New("invalid broker response")
	}
	if result.Status != 200 {
		return fmt.Errorf("rates provider returned HTTP %d", result.Status)
	}
	raw, e := base64.StdEncoding.DecodeString(result.Body)
	if e != nil || len(raw) > 16384 {
		return errors.New("invalid rates body")
	}
	var values []rate
	decoder = json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if e = decoder.Decode(&values); e != nil || len(values) != 1 || decoder.Decode(&extra) != io.EOF {
		return errors.New("unexpected rates schema")
	}
	v := values[0]
	number, e := v.Rate.Float64()
	if v.Base != in.Base || v.Quote != in.Quote || v.Date != in.Date || e != nil || math.IsNaN(number) || math.IsInf(number, 0) || number <= 0 {
		return errors.New("rates response differs from requested pair/date or has invalid rate")
	}
	return json.NewEncoder(os.Stdout).Encode(values)
}

func currency(s string) bool {
	if len(s) != 3 {
		return false
	}
	for i := 0; i < 3; i++ {
		if s[i] < 'A' || s[i] > 'Z' {
			return false
		}
	}
	return true
}
