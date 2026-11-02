//go:build ignore

// A saved read-only browser workflow. The trusted coordinator binds admitted
// input to the declared Best Buy fulfillment URL and observes its JSON; this
// process is never given arbitrary URL, browser or direct network authority.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

func invoke(operation string, arguments any) (json.RawMessage, error) {
	encoded, err := json.Marshal(map[string]any{"operation": operation, "arguments": arguments})
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequest("POST", os.Getenv("WORKFLOW_INTERACTIVE_URL")+"/v1/call", bytes.NewReader(encoded))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Authorization", "Bearer "+os.Getenv("WORKFLOW_INTERACTIVE_TOKEN"))
	client := &http.Client{Timeout: 15 * time.Second}
	if socket := os.Getenv("WORKFLOW_BROKER_SOCKET"); socket != "" {
		client.Transport = &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		}}
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("interactive operation refused: %d", response.StatusCode)
	}
	var reply struct {
		Result json.RawMessage `json:"result"`
	}
	decoder := json.NewDecoder(io.LimitReader(response.Body, 1<<20))
	if err := decoder.Decode(&reply); err != nil || len(reply.Result) == 0 {
		return nil, errors.New("invalid interactive result")
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return nil, errors.New("trailing interactive response")
	}
	return reply.Result, nil
}

func digits(value string, min, max int, leadingZero bool) bool {
	if len(value) < min || len(value) > max || (!leadingZero && len(value) > 1 && value[0] == '0') {
		return false
	}
	for _, r := range value {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

type input struct {
	SKU   string `json:"sku"`
	Zip   string `json:"zip"`
	Store string `json:"store"`
}
type availability struct {
	SKU                       string `json:"sku"`
	ShippingSKU               string `json:"shipping_sku"`
	Zip                       string `json:"zip"`
	Store                     string `json:"store"`
	Condition                 string `json:"condition"`
	ShippingCondition         string `json:"shipping_condition"`
	StoreName                 string `json:"store_name"`
	StoreZip                  string `json:"store_zip"`
	PickupEligible            *bool  `json:"pickup_eligible"`
	InStoreInventoryAvailable *bool  `json:"instore_inventory_available"`
	ShippingEligible          *bool  `json:"shipping_eligible"`
	PickupRecords             []struct {
		SKU   string `json:"sku"`
		Store *struct {
			ID   string `json:"storeId"`
			Name string `json:"name"`
			Zip  string `json:"zip"`
		} `json:"store"`
		Availability []struct {
			Condition string `json:"condition"`
			Eligible  *bool  `json:"pickupEligible"`
			Inventory *bool  `json:"instoreInventoryAvailable"`
		} `json:"ispuAvailability"`
	} `json:"pickup_records"`
	ShippingRecords []struct {
		SKU          string `json:"sku"`
		Zip          string `json:"destinationZipCode"`
		Availability []struct {
			Condition string `json:"condition"`
			Eligible  *bool  `json:"shippingEligible"`
		} `json:"shippingAvailability"`
	} `json:"shipping_records"`
}

func check(in input, got availability) error {
	if got.SKU != in.SKU || got.ShippingSKU != in.SKU || got.Zip != in.Zip || got.Store != in.Store || got.Condition != "NEW" || got.ShippingCondition != "NEW" || strings.TrimSpace(got.StoreName) == "" || len(got.StoreName) > 200 || !digits(got.StoreZip, 5, 5, true) || got.PickupEligible == nil || got.InStoreInventoryAvailable == nil || got.ShippingEligible == nil || len(got.PickupRecords) != 1 || len(got.ShippingRecords) != 1 {
		return errors.New("fulfillment identity, scope, or fields missing or ambiguous")
	}
	p, s := got.PickupRecords[0], got.ShippingRecords[0]
	if p.SKU != in.SKU || s.SKU != in.SKU || s.Zip != in.Zip || p.Store == nil || p.Store.ID != in.Store || p.Store.Name != got.StoreName || p.Store.Zip != got.StoreZip || len(p.Availability) != 1 || len(s.Availability) != 1 {
		return errors.New("fulfillment product, store or destination mismatch")
	}
	pa, sa := p.Availability[0], s.Availability[0]
	if pa.Condition != "NEW" || sa.Condition != "NEW" || pa.Eligible == nil || pa.Inventory == nil || sa.Eligible == nil || *pa.Eligible != *got.PickupEligible || *pa.Inventory != *got.InStoreInventoryAvailable || *sa.Eligible != *got.ShippingEligible {
		return errors.New("fulfillment condition or provider fields conflict")
	}
	return nil
}

func run() error {
	var in input
	decoder := json.NewDecoder(io.LimitReader(os.Stdin, 8192))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&in); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return errors.New("input must be one JSON object")
	}
	if !digits(in.SKU, 1, 12, false) || !digits(in.Zip, 5, 5, true) || !digits(in.Store, 1, 6, false) {
		return errors.New("invalid SKU, ZIP, or store ID")
	}
	if _, err := invoke("browser.navigate", map[string]any{"page": "result"}); err != nil {
		return err
	}
	var projected json.RawMessage
	var err error
	for i := 0; i < 4; i++ {
		projected, err = invoke("browser.json_snapshot", map[string]any{})
		if err == nil {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil {
		return err
	}
	var got availability
	if err = json.Unmarshal(projected, &got); err != nil {
		return err
	}
	if err = check(in, got); err != nil {
		return err
	}
	_, err = os.Stdout.Write(append(projected, '\n'))
	return err
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
