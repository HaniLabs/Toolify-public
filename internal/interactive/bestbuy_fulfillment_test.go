package interactive

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

func fulfillmentURL(sku, zip, store string) string {
	values, _ := json.Marshal(map[string]any{"fulfillmentOptionsInput": map[string]any{
		"sku": sku, "buttonState": map[string]any{"context": "PDP", "destinationZipCode": zip, "fulfillmentOption": "PICKUP", "storeId": store},
		"inStorePickup": map[string]any{"storeId": store}, "shipping": map[string]any{"destinationZipCode": zip},
	}})
	q := url.Values{"variables": {string(values)}}
	return "https://www.bestbuy.com/gateway/graphql/fulfillment?" + q.Encode()
}

func fulfillmentFixture() map[string]any {
	return map[string]any{"data": map[string]any{"fulfillmentOptions": map[string]any{
		"buttonStates":    []any{map[string]any{"skuId": "6458411", "condition": "NEW", "fulfillmentOption": "PICKUP", "buttonState": "ADD_TO_CART"}},
		"deliveryDetails": []any{map[string]any{"sku": "6458411", "destinationZipCode": nil, "deliveryAvailability": []any{map[string]any{"condition": "NEW"}}}},
		"ispuDetails":     []any{map[string]any{"sku": "6458411", "store": map[string]any{"storeId": "7", "name": "Roseville", "zip": "55113"}, "ispuAvailability": []any{map[string]any{"condition": "NEW", "pickupEligible": true, "instoreInventoryAvailable": false}}}},
		"shippingDetails": []any{map[string]any{"sku": "6458411", "destinationZipCode": "55423", "shippingAvailability": []any{map[string]any{"condition": "NEW", "shippingEligible": true}}}},
	}}}
}

func projectFulfillmentFixture(t *testing.T, f map[string]any) (BestBuyFulfillment, error) {
	t.Helper()
	raw, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	return ProjectBestBuyFulfillment(raw, fulfillmentURL("6458411", "55423", "7"), "6458411", "55423", "7")
}

func TestBestBuyFulfillmentReturnsLiteralFields(t *testing.T) {
	out, err := projectFulfillmentFixture(t, fulfillmentFixture())
	if err != nil || out.SKU != "6458411" || out.DestinationZipCode != "55423" || out.StoreZip != "55113" || out.StoreID != "7" || out.StoreName != "Roseville" || out.Condition != "NEW" || !out.PickupEligible || out.InstoreInventoryAvailable || !out.ShippingEligible {
		t.Fatalf("unexpected projection: %+v, %v", out, err)
	}
}

func TestBestBuyFulfillmentRefusesMissingConflictAndAmbiguity(t *testing.T) {
	for _, mutate := range []func(map[string]any){
		func(o map[string]any) { o["buttonStates"].([]any)[0].(map[string]any)["skuId"] = "1111111" },
		func(o map[string]any) {
			o["deliveryDetails"].([]any)[0].(map[string]any)["destinationZipCode"] = "11111"
		},
		func(o map[string]any) {
			o["deliveryDetails"].([]any)[0].(map[string]any)["deliveryAvailability"].([]any)[0].(map[string]any)["condition"] = "OPEN_BOX"
		},
		func(o map[string]any) { delete(o, "ispuDetails") },
		func(o map[string]any) {
			o["ispuDetails"] = append(o["ispuDetails"].([]any), o["ispuDetails"].([]any)[0])
		},
		func(o map[string]any) {
			o["shippingDetails"].([]any)[0].(map[string]any)["destinationZipCode"] = "11111"
		},
		func(o map[string]any) { o["ispuDetails"].([]any)[0].(map[string]any)["sku"] = "1111111" },
		func(o map[string]any) {
			o["ispuDetails"].([]any)[0].(map[string]any)["store"].(map[string]any)["storeId"] = "8"
		},
		func(o map[string]any) {
			o["ispuDetails"].([]any)[0].(map[string]any)["ispuAvailability"].([]any)[0].(map[string]any)["condition"] = "OPEN_BOX"
		},
		func(o map[string]any) {
			o["ispuDetails"].([]any)[0].(map[string]any)["ispuAvailability"].([]any)[0].(map[string]any)["instoreInventoryAvailable"] = nil
		},
		func(o map[string]any) {
			a := o["shippingDetails"].([]any)[0].(map[string]any)
			a["shippingAvailability"] = append(a["shippingAvailability"].([]any), a["shippingAvailability"].([]any)[0])
		},
	} {
		f := fulfillmentFixture()
		mutate(f["data"].(map[string]any)["fulfillmentOptions"].(map[string]any))
		if _, err := projectFulfillmentFixture(t, f); err == nil {
			t.Fatal("accepted malformed or ambiguous fulfillment response")
		}
	}
	f := fulfillmentFixture()
	f["errors"] = []any{map[string]any{"message": "provider error"}}
	if _, err := projectFulfillmentFixture(t, f); err == nil {
		t.Fatal("accepted provider error")
	}
}

func TestBestBuyFulfillmentExactQueryAndJSON(t *testing.T) {
	raw, _ := json.Marshal(fulfillmentFixture())
	url1 := fulfillmentURL("6458411", "55423", "7")
	for _, u := range []string{
		url1 + "&extra=1", url1 + "&variables=%7B%7D", fulfillmentURL("6458412", "55423", "7"), fulfillmentURL("6458411", "55424", "7"), fulfillmentURL("6458411", "55423", "8"), strings.Replace(url1, "www.bestbuy.com", "evil.test", 1),
	} {
		if _, err := ProjectBestBuyFulfillment(raw, u, "6458411", "55423", "7"); err == nil {
			t.Fatalf("accepted wrong query: %s", u)
		}
	}
	duplicate := strings.Replace(string(raw), `"sku":"6458411"`, `"sku":"6458411","sku":"6458412"`, 1)
	if _, err := ProjectBestBuyFulfillment([]byte(duplicate), url1, "6458411", "55423", "7"); err == nil {
		t.Fatal("accepted duplicate response key")
	}
}
