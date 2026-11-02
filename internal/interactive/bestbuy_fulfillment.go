package interactive

import (
	"encoding/json"
	"errors"
	"net/url"
	"strings"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/jsonvalue"
)

// BestBuyFulfillment contains literal fields from one observed Best Buy
// response. The fields describe provider-reported eligibility and inventory at
// the selected store; they are not a guarantee of sale, reservation, future
// availability, or of eligibility for a different store or destination.
type BestBuyFulfillment struct {
	SKU                       string `json:"sku"`
	Condition                 string `json:"condition"`
	DestinationZipCode        string `json:"destination_zip_code"`
	StoreID                   string `json:"store_id"`
	StoreName                 string `json:"store_name"`
	StoreZip                  string `json:"store_zip"`
	PickupEligible            bool   `json:"pickup_eligible"`
	InstoreInventoryAvailable bool   `json:"instore_inventory_available"`
	ShippingEligible          bool   `json:"shipping_eligible"`
}

func asciiDigits(value string, min, max int) bool {
	if len(value) < min || len(value) > max {
		return false
	}
	for _, r := range value {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// ProjectBestBuyFulfillment binds the exact observed query and response to
// three admitted input values and the NEW condition. This function does not
// attest an HTTP response, browser target, capture freshness, status code or
// evidence provenance; the calling coordinator must establish those facts.
// It refuses missing, null, multiple or mismatched matching records rather than
// treating unknown as false. The endpoint is based on observed site behavior,
// not a documented stable public API contract.
func ProjectBestBuyFulfillment(source json.RawMessage, observedURL, sku, destinationZip, storeID string) (BestBuyFulfillment, error) {
	var out BestBuyFulfillment
	if !asciiDigits(sku, 5, 10) || !asciiDigits(destinationZip, 5, 5) || !asciiDigits(storeID, 1, 10) || len(source) == 0 || len(source) > 64<<10 || len(observedURL) > 4096 {
		return out, errors.New("invalid bounded Best Buy fulfillment inputs")
	}
	u, err := url.Parse(observedURL)
	if err != nil || u.Scheme != "https" || u.Host != "www.bestbuy.com" || u.User != nil || u.Path != "/gateway/graphql/fulfillment" || u.RawPath != "" || u.Fragment != "" || u.String() != observedURL {
		return out, errors.New("invalid Best Buy fulfillment endpoint")
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil || len(q) != 1 || len(q["variables"]) != 1 {
		return out, errors.New("unexpected fulfillment query parameters")
	}
	variables := []byte(q["variables"][0])
	expected, _ := json.Marshal(map[string]any{"fulfillmentOptionsInput": map[string]any{
		"sku":           sku,
		"buttonState":   map[string]any{"context": "PDP", "destinationZipCode": destinationZip, "fulfillmentOption": "PICKUP", "storeId": storeID},
		"inStorePickup": map[string]any{"storeId": storeID},
		"shipping":      map[string]any{"destinationZipCode": destinationZip},
	}})
	if !jsonvalue.Equal(variables, expected) {
		return out, errors.New("fulfillment query does not match admitted input")
	}
	if _, err := jsonvalue.Decode(source); err != nil {
		return out, errors.New("invalid or ambiguous fulfillment JSON")
	}
	var response struct {
		Errors json.RawMessage `json:"errors"`
		Data   *struct {
			Options *struct {
				Buttons []struct {
					SKU               string `json:"skuId"`
					Condition         string `json:"condition"`
					FulfillmentOption string `json:"fulfillmentOption"`
					ButtonState       string `json:"buttonState"`
				} `json:"buttonStates"`
				Delivery []struct {
					SKU          string  `json:"sku"`
					Destination  *string `json:"destinationZipCode"`
					Availability []struct {
						Condition string `json:"condition"`
					} `json:"deliveryAvailability"`
				} `json:"deliveryDetails"`
				Pickup []struct {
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
				} `json:"ispuDetails"`
				Shipping []struct {
					SKU          string `json:"sku"`
					Destination  string `json:"destinationZipCode"`
					Availability []struct {
						Condition string `json:"condition"`
						Eligible  *bool  `json:"shippingEligible"`
					} `json:"shippingAvailability"`
				} `json:"shippingDetails"`
			} `json:"fulfillmentOptions"`
		} `json:"data"`
	}
	if json.Unmarshal(source, &response) != nil || len(response.Errors) != 0 || response.Data == nil || response.Data.Options == nil {
		return out, errors.New("fulfillment response has missing data or errors")
	}
	buttons, delivery := response.Data.Options.Buttons, response.Data.Options.Delivery
	if len(buttons) != 1 || buttons[0].SKU != sku || buttons[0].Condition != "NEW" || buttons[0].FulfillmentOption != "PICKUP" || buttons[0].ButtonState == "" || len(delivery) != 1 || delivery[0].SKU != sku || delivery[0].Destination != nil && *delivery[0].Destination != destinationZip || len(delivery[0].Availability) != 1 || delivery[0].Availability[0].Condition != "NEW" {
		return out, errors.New("fulfillment response has conflicting product, condition, or destination")
	}
	pickup, shipping := response.Data.Options.Pickup, response.Data.Options.Shipping
	if len(pickup) != 1 || len(shipping) != 1 || pickup[0].SKU != sku || shipping[0].SKU != sku || pickup[0].Store == nil || pickup[0].Store.ID != storeID || strings.TrimSpace(pickup[0].Store.Name) == "" || len(pickup[0].Store.Name) > 200 || !asciiDigits(pickup[0].Store.Zip, 5, 5) || shipping[0].Destination != destinationZip || len(pickup[0].Availability) != 1 || len(shipping[0].Availability) != 1 {
		return out, errors.New("fulfillment product or location is missing, conflicting, or ambiguous")
	}
	p, s := pickup[0].Availability[0], shipping[0].Availability[0]
	if p.Condition != "NEW" || s.Condition != "NEW" || p.Eligible == nil || p.Inventory == nil || s.Eligible == nil {
		return out, errors.New("NEW fulfillment fields missing or ambiguous")
	}
	return BestBuyFulfillment{SKU: sku, Condition: "NEW", DestinationZipCode: destinationZip, StoreID: storeID, StoreName: pickup[0].Store.Name, StoreZip: pickup[0].Store.Zip, PickupEligible: *p.Eligible, InstoreInventoryAvailable: *p.Inventory, ShippingEligible: *s.Eligible}, nil
}
