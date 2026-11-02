package interactive

import (
	"encoding/json"
	"strings"
	"testing"
)

const testBestBuyPage = "https://www.bestbuy.com/product/sample-item/SAMPLE/sku/6458411"

func stockNode(ref, role, name, frame, visibility string) map[string]any {
	return map[string]any{"ref": ref, "role": role, "name": name, "frame": frame, "visibility": visibility, "states": map[string]any{}}
}

func stockSnapshot(complete bool) map[string]any {
	return map[string]any{
		"target_id": "target", "page": map[string]any{"url": testBestBuyPage, "title": "Sample product - Best Buy"},
		"snapshot":     map[string]any{"id": "p1", "format": "semantic_v2", "scope": "viewport", "complete": complete},
		"refs":         []any{stockNode("p1:1", "radio", "Shipping – $3.99 Tomorrow", "main", "in_viewport"), stockNode("p1:2", "radio", "Pickup – FREE Today", "main", "in_viewport")},
		"content_refs": []any{stockNode("p1:3", "statictext", "6458411", "main", "in_viewport"), stockNode("p1:4", "statictext", "Pickup at Roseville", "main", "in_viewport")},
	}
}

func projectStock(t *testing.T, snap map[string]any) (BestBuyObservation, error) {
	t.Helper()
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	return ProjectBestBuyObservation(raw, testBestBuyPage, "6458411", "target", "run/event")
}

func TestBestBuyObservedLiteralsAndIncompleteUnknown(t *testing.T) {
	complete, err := projectStock(t, stockSnapshot(true))
	if err != nil || complete.IdentityStatus != "observed" || complete.Shipping.Status != "observed" || complete.Pickup.Status != "observed" || complete.PickupStore.Status != "observed" || complete.Shipping.Label != "Shipping – $3.99 Tomorrow" || complete.PickupStore.Label != "Pickup at Roseville" || complete.EvidenceRef != "run/event" {
		t.Fatalf("complete = %+v, %v", complete, err)
	}
	partial, err := projectStock(t, stockSnapshot(false))
	if err != nil || partial.Complete || partial.IdentityStatus != "unknown" || partial.Shipping.Status != "unknown" || partial.Pickup.Status != "unknown" || partial.PickupStore.Status != "unknown" || partial.Shipping.Label != "Shipping – $3.99 Tomorrow" || partial.PickupStore.Label != "Pickup at Roseville" {
		t.Fatalf("incomplete = %+v, %v", partial, err)
	}
}

func TestBestBuyMissingConflictingOrHiddenIsNeverOutOfStock(t *testing.T) {
	s := stockSnapshot(true)
	s["refs"] = []any{stockNode("p1:1", "radio", "Shipping – Available", "main", "in_viewport"), stockNode("p1:2", "radio", "Shipping – Unavailable", "main", "in_viewport"), stockNode("p1:5", "radio", "Pickup – FREE Today", "main", "offscreen"), stockNode("p1:6", "radio", "Pickup – FREE Today", "child", "in_viewport")}
	s["content_refs"] = []any{stockNode("p1:3", "statictext", "6458411", "main", "in_viewport")}
	out, err := projectStock(t, s)
	if err != nil || out.Shipping.Status != "ambiguous" || out.Shipping.Label != "" || out.Pickup.Status != "unknown" || out.PickupStore.Status != "unknown" {
		t.Fatalf("ambiguous = %+v, %v", out, err)
	}
	s["content_refs"] = []any{stockNode("p1:3", "statictext", "wrong sku", "main", "in_viewport")}
	out, err = projectStock(t, s)
	if err != nil || out.IdentityStatus != "unknown" || out.Shipping.Status != "unknown" || out.Shipping.Label != "" {
		t.Fatalf("missing identity = %+v, %v", out, err)
	}
	s["content_refs"] = []any{stockNode("p1:3", "statictext", "6458411", "main", "in_viewport"), stockNode("p1:4", "statictext", "6458411", "main", "in_viewport")}
	out, err = projectStock(t, s)
	if err != nil || out.IdentityStatus != "ambiguous" || out.Shipping.Label != "" {
		t.Fatalf("duplicate identity = %+v, %v", out, err)
	}
}

func TestBestBuyStrictPageTargetAndInputBinding(t *testing.T) {
	raw, _ := json.Marshal(stockSnapshot(true))
	for _, tc := range []struct{ page, sku, target, evidence string }{
		{testBestBuyPage, "6458411", "other", "run/event"},
		{testBestBuyPage, "6458412", "target", "run/event"},
		{testBestBuyPage + "?x=1", "6458411", "target", "run/event"},
		{strings.Replace(testBestBuyPage, "www.bestbuy.com", "www.bestbuy.com.evil.test", 1), "6458411", "target", "run/event"},
		{strings.Replace(testBestBuyPage, "/sku/", "/%73ku/", 1), "6458411", "target", "run/event"},
		{testBestBuyPage, "6458411", "target", ""},
	} {
		if _, err := ProjectBestBuyObservation(raw, tc.page, tc.sku, tc.target, tc.evidence); err == nil {
			t.Fatalf("accepted invalid binding: %+v", tc)
		}
	}
	duplicate := strings.Replace(string(raw), `"target_id":"target"`, `"target_id":"target","target_id":"other"`, 1)
	if _, err := ProjectBestBuyObservation([]byte(duplicate), testBestBuyPage, "6458411", "target", "run/event"); err == nil {
		t.Fatal("accepted duplicate JSON property")
	}
	s := stockSnapshot(true)
	s["refs"] = append(s["refs"].([]any), stockNode("p1:3", "radio", "Pickup – Ready", "main", "in_viewport"))
	if _, err := projectStock(t, s); err == nil {
		t.Fatal("accepted reused node reference")
	}
}
