package interactive

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

func fulfillmentTemplate() CompositeQueryTemplate {
	return CompositeQueryTemplate{
		Endpoint: "https://www.bestbuy.com/gateway/graphql/fulfillment",
		QueryKey: "variables",
		Object:   json.RawMessage(`{"fulfillmentOptionsInput":{"buttonState":{"context":"PDP","destinationZipCode":"","fulfillmentOption":"PICKUP","storeId":""},"inStorePickup":{"storeId":""},"shipping":{"destinationZipCode":""},"sku":""}}`),
		Fields: map[string]CompositeField{
			"sku": {MinDigits: 1, MaxDigits: 12}, "zip": {MinDigits: 5, MaxDigits: 5, AllowLeadingZero: true}, "store": {MinDigits: 1, MaxDigits: 6},
		},
		Slots: []CompositeSlot{
			{Path: []string{"fulfillmentOptionsInput", "sku"}, Field: "sku"},
			{Path: []string{"fulfillmentOptionsInput", "buttonState", "destinationZipCode"}, Field: "zip"},
			{Path: []string{"fulfillmentOptionsInput", "shipping", "destinationZipCode"}, Field: "zip"},
			{Path: []string{"fulfillmentOptionsInput", "buttonState", "storeId"}, Field: "store"},
			{Path: []string{"fulfillmentOptionsInput", "inStorePickup", "storeId"}, Field: "store"},
		},
	}
}

func TestBindCompositeQueryRepeatsInputsAndBindsURL(t *testing.T) {
	policy := fulfillmentTemplate()
	input := json.RawMessage(`{"sku":"6458411","zip":"02108","store":"7"}`)
	origins := []string{"https://www.bestbuy.com"}
	bound, err := BindCompositeQuery(policy, input, origins)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(bound.Value, `"02108"`) != 2 || strings.Count(bound.Value, `"7"`) != 2 || !strings.Contains(bound.Value, `"sku":"6458411"`) || !strings.Contains(bound.Value, `"context":"PDP"`) {
		t.Fatalf("input fields or fixed context lost: %s", bound.Value)
	}
	if !MatchesCompositeQuery(policy, input, origins, bound.URL) {
		t.Fatal("exact generated URL not accepted")
	}
	for _, other := range []string{
		`{"sku":"6458412","zip":"02108","store":"7"}`,
		`{"sku":"6458411","zip":"02109","store":"7"}`,
		`{"sku":"6458411","zip":"02108","store":"8"}`,
	} {
		if MatchesCompositeQuery(policy, json.RawMessage(other), origins, bound.URL) {
			t.Errorf("accepted evidence bound to a different input: %s", other)
		}
	}
	for _, observed := range []string{
		bound.URL + "&variables=x", bound.URL + "&extra=x", bound.URL + "#x",
		strings.Replace(bound.URL, "www.bestbuy.com", "www.bestbuy.com.evil.test", 1),
		strings.Replace(bound.URL, "graphql/fulfillment", "graphql/other", 1),
		strings.Replace(bound.URL, "02108", "02109", 1),
	} {
		if MatchesCompositeQuery(policy, input, origins, observed) {
			t.Errorf("accepted altered observed URL %q", observed)
		}
	}
	changed := url.Values{"variables": []string{strings.Replace(bound.Value, `"02108"`, `"02109"`, 1)}}
	if MatchesCompositeQuery(policy, input, origins, policy.Endpoint+"?"+changed.Encode()) {
		t.Fatal("accepted query whose repeated ZIP values disagree")
	}
}

func TestBindCompositeQueryRejectsInputsAndPolicyEscapes(t *testing.T) {
	policy := fulfillmentTemplate()
	origins := []string{"https://www.bestbuy.com"}
	input := json.RawMessage(`{"sku":"6458411","zip":"02108","store":"7"}`)
	for _, raw := range []string{
		`{"sku":"6458411","zip":"02108"}`, `{"sku":"6458411","zip":"02108","store":"7","extra":"1"}`,
		`{"sku":"6458411","sku":"2","zip":"02108","store":"7"}`, `{"sku":"1%2F2","zip":"02108","store":"7"}`,
		`{"sku":"1?x","zip":"02108","store":"7"}`, `{"sku":"1","zip":"02108","store":"07"}`,
		`{"sku":"1","zip":"２１０８","store":"7"}`, `{"sku":1,"zip":"02108","store":"7"}`,
	} {
		if result, err := BindCompositeQuery(policy, json.RawMessage(raw), origins); err == nil {
			t.Errorf("accepted malformed input %s: %s", raw, result.URL)
		}
	}
	for _, endpoint := range []string{
		"https://www.bestbuy.com.evil.test/gateway/graphql/fulfillment",
		"https://www.bestbuy.com:443/gateway/graphql/fulfillment",
		"https://www.bestbuy.com@gateway.evil.test/graphql/fulfillment",
		"https://www.bestbuy.com/gateway/%2e%2e/admin",
		"https://www.bestbuy.com/gateway/../admin",
		"https://www.bestbuy.com/gateway/graphql/fulfillment?x=1",
		"https://www.bestbuy.com/gateway/graphql/fulfillment#x",
		"http://www.bestbuy.com/gateway/graphql/fulfillment",
	} {
		copy := policy
		copy.Endpoint = endpoint
		if result, err := BindCompositeQuery(copy, input, origins); err == nil {
			t.Errorf("accepted malformed endpoint %s: %s", endpoint, result.URL)
		}
	}
	policy.Slots = policy.Slots[:len(policy.Slots)-1]
	if _, err := BindCompositeQuery(policy, input, origins); err == nil {
		t.Fatal("accepted unbound repeated store placeholder")
	}
	policy = fulfillmentTemplate()
	policy.Slots = append(policy.Slots, policy.Slots[0])
	if _, err := BindCompositeQuery(policy, input, origins); err == nil {
		t.Fatal("accepted duplicate path")
	}
	policy = fulfillmentTemplate()
	policy.Slots[0].Path = []string{"fulfillmentOptionsInput", "buttonState", "context"}
	if _, err := BindCompositeQuery(policy, input, origins); err == nil {
		t.Fatal("accepted override of fixed context")
	}
	policy = fulfillmentTemplate()
	policy.Object = json.RawMessage(`{"a":"","a":""}`)
	if _, err := BindCompositeQuery(policy, input, origins); err == nil {
		t.Fatal("accepted duplicate template members")
	}
}
