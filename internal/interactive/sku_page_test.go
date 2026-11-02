package interactive

import (
	"encoding/json"
	"testing"
)

func TestResolveSKUPageBindingAndRefusals(t *testing.T) {
	policy := SKUPageTemplate{Prefix: "https://www.bestbuy.com/site/sku/", Suffix: ".p", InputField: "sku", MinDigits: 1, MaxDigits: 12}
	origins := []string{"https://www.bestbuy.com"}
	want := "https://www.bestbuy.com/site/sku/6458411.p"
	got, err := ResolveSKUPage(policy, json.RawMessage(`{"sku":"6458411"}`), origins)
	if err != nil || got != want {
		t.Fatalf("got %q, %v; want %q", got, err, want)
	}
	for _, input := range []string{
		`{}`, `null`, `[]`, `{"sku":6458411}`, `{"sku":""}`, `{"sku":"06458411"}`,
		`{"sku":"6458411","sku":"123"}`, `{"sku":"6458411","scope":"shipping"}`,
		`{"sku":"1/2"}`, `{"sku":"1%2f2"}`, `{"sku":"1?x=2"}`, `{"sku":"1#x"}`,
		`{"sku":"-1"}`, `{"sku":"１"}`, `{"sku":"1234567890123"}`, `{"sku":"1"} {}`,
	} {
		if url, err := ResolveSKUPage(policy, json.RawMessage(input), origins); err == nil {
			t.Errorf("accepted input %s: %s", input, url)
		}
	}
	if _, err := ResolveSKUPage(policy, json.RawMessage(`{"sku":"1"}`), []string{"https://www.bestbuy.com.evil.test"}); err == nil {
		t.Fatal("accepted a different origin")
	}
	if !MatchesSKUPage(policy, json.RawMessage(`{"sku":"6458411"}`), origins, want) {
		t.Fatal("refused the exact input-bound page")
	}
	for _, observed := range []string{
		"https://www.bestbuy.com/site/sku/123.p", "https://www.bestbuy.com/product/6458411",
		"https://www.bestbuy.com/site/sku/6458411.p?x=1", "https://www.bestbuy.com.evil.test/site/sku/6458411.p",
	} {
		if MatchesSKUPage(policy, json.RawMessage(`{"sku":"6458411"}`), origins, observed) {
			t.Errorf("accepted wrong observed page %q", observed)
		}
	}
}

func TestResolveSKUPageRejectsTemplateEscapes(t *testing.T) {
	input := json.RawMessage(`{"sku":"123"}`)
	base := SKUPageTemplate{Prefix: "https://shop.test/product/", InputField: "sku", MinDigits: 1, MaxDigits: 12}
	tests := []SKUPageTemplate{
		{Prefix: "https://shop.test", InputField: "sku", MinDigits: 1, MaxDigits: 12},
		{Prefix: "https://shop.test@evil.test/product/", InputField: "sku", MinDigits: 1, MaxDigits: 12},
		{Prefix: "https://shop.test/product/%2e%2e/", InputField: "sku", MinDigits: 1, MaxDigits: 12},
		{Prefix: "https://shop.test/product/../", InputField: "sku", MinDigits: 1, MaxDigits: 12},
		{Prefix: "https://shop.test/product//", InputField: "sku", MinDigits: 1, MaxDigits: 12},
		{Prefix: "https://shop.test/product/", Suffix: "?x=1", InputField: "sku", MinDigits: 1, MaxDigits: 12},
		{Prefix: "https://shop.test/product/", Suffix: "#fragment", InputField: "sku", MinDigits: 1, MaxDigits: 12},
		{Prefix: "https://shop.test/product/", Suffix: "/../../admin", InputField: "sku", MinDigits: 1, MaxDigits: 12},
		{Prefix: "https://shop.test/product/", Suffix: "%2fadmin", InputField: "sku", MinDigits: 1, MaxDigits: 12},
		{Prefix: "http://shop.test/product/", InputField: "sku", MinDigits: 1, MaxDigits: 12},
		{Prefix: "https://shop.test:443/product/", InputField: "sku", MinDigits: 1, MaxDigits: 12},
	}
	if _, err := ResolveSKUPage(base, input, []string{"https://shop.test"}); err != nil {
		t.Fatalf("valid template rejected: %v", err)
	}
	for _, tc := range tests {
		if page, err := ResolveSKUPage(tc, input, []string{"https://shop.test"}); err == nil {
			t.Errorf("accepted template %+v: %s", tc, page)
		}
	}
	loopback := SKUPageTemplate{Prefix: "http://127.0.0.1:8123/items/", InputField: "sku", MinDigits: 1, MaxDigits: 12}
	if _, err := ResolveSKUPage(loopback, input, []string{"http://127.0.0.1:8123"}); err != nil {
		t.Fatalf("literal loopback fixture rejected: %v", err)
	}
}
