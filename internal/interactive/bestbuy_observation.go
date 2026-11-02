package interactive

import (
	"encoding/json"
	"errors"
	"net/url"
	"strings"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/jsonvalue"
)

// BestBuyObservation is a projection of literal page text, not an inventory
// result. In particular, an absent label never means that an item is out of
// stock. In an incomplete snapshot even an observed label remains unknown as a
// fulfillment conclusion. The coordinator must independently attest the
// capture, target, evidence reference, timing, and page ownership.
type BestBuyObservation struct {
	EvidenceRef    string              `json:"evidence_ref"`
	TargetID       string              `json:"target_id"`
	SnapshotID     string              `json:"snapshot_id"`
	PageURL        string              `json:"page_url"`
	PageTitle      string              `json:"page_title"`
	SKU            string              `json:"sku"`
	Complete       bool                `json:"snapshot_complete"`
	IdentityStatus string              `json:"identity_status"`
	Shipping       BestBuyVisibleLabel `json:"shipping"`
	Pickup         BestBuyVisibleLabel `json:"pickup"`
	PickupStore    BestBuyVisibleLabel `json:"pickup_store"`
}

// Status is "unknown", "ambiguous", or "observed". "observed" only means a
// unique literal label was present in a complete snapshot, never an inventory
// guarantee. Incomplete snapshots retain any unique observed literal label,
// but their status remains unknown.
type BestBuyVisibleLabel struct {
	Status string `json:"status"`
	Label  string `json:"label,omitempty"`
}

type bestBuyNode struct {
	Ref        string         `json:"ref"`
	Role       string         `json:"role"`
	Name       *string        `json:"name"`
	Frame      string         `json:"frame"`
	Visibility string         `json:"visibility"`
	States     map[string]any `json:"states"`
}

// ProjectBestBuyObservation projects one semantic_v2 result against an exact
// coordinator-supplied target, page and SKU. It is not an evidence-admission
// or workflow authorization API. Its caller is responsible for validating that
// evidenceRef really identifies this protected, fresh browser observation.
func ProjectBestBuyObservation(source json.RawMessage, page, sku, target, evidenceRef string) (BestBuyObservation, error) {
	var out BestBuyObservation
	if len(source) == 0 || len(source) > 1<<20 || len(target) == 0 || len(target) > 256 || len(evidenceRef) == 0 || len(evidenceRef) > 512 || !strings.Contains(evidenceRef, "/") {
		return out, errors.New("invalid bounded observation or provenance")
	}
	if len(sku) < 5 || len(sku) > 10 {
		return out, errors.New("invalid SKU")
	}
	for _, r := range sku {
		if r < '0' || r > '9' {
			return out, errors.New("SKU must contain ASCII digits")
		}
	}
	u, err := url.Parse(page)
	if err != nil || u.Scheme != "https" || u.Host != "www.bestbuy.com" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.RawPath != "" || !strings.HasPrefix(u.Path, "/product/") || !strings.HasSuffix(u.Path, "/sku/"+sku) || strings.Contains(u.Path, "//") || strings.Contains(u.Path, "/../") || strings.Contains(u.Path, "/./") || u.String() != page {
		return out, errors.New("page must be the exact canonical Best Buy product SKU URL")
	}
	// Reject ambiguous JSON before decoding into structs. Snapshot provenance is
	// still the caller's responsibility; this only bounds and parses the data.
	if _, err := jsonvalue.Decode(source); err != nil {
		return out, err
	}
	var snap struct {
		Target string `json:"target_id"`
		Page   struct {
			URL   string `json:"url"`
			Title string `json:"title"`
		} `json:"page"`
		Snapshot struct {
			ID       string `json:"id"`
			Format   string `json:"format"`
			Scope    string `json:"scope"`
			Complete *bool  `json:"complete"`
		} `json:"snapshot"`
		Refs        []bestBuyNode `json:"refs"`
		ContentRefs []bestBuyNode `json:"content_refs"`
	}
	if err := json.Unmarshal(source, &snap); err != nil || snap.Target != target || snap.Page.URL != page || snap.Page.Title == "" || len(snap.Page.Title) > 1024 || snap.Snapshot.ID == "" || len(snap.Snapshot.ID) > 256 || snap.Snapshot.Format != "semantic_v2" || snap.Snapshot.Scope != "viewport" || snap.Snapshot.Complete == nil || len(snap.Refs)+len(snap.ContentRefs) > 20000 {
		return out, errors.New("snapshot target, page, scope, or format mismatch")
	}
	out = BestBuyObservation{EvidenceRef: evidenceRef, TargetID: target, SnapshotID: snap.Snapshot.ID, PageURL: page, PageTitle: snap.Page.Title, SKU: sku, Complete: *snap.Snapshot.Complete, IdentityStatus: "unknown", Shipping: BestBuyVisibleLabel{Status: "unknown"}, Pickup: BestBuyVisibleLabel{Status: "unknown"}, PickupStore: BestBuyVisibleLabel{Status: "unknown"}}
	eligible := func(n bestBuyNode) bool {
		return n.Name != nil && n.Ref != "" && len(n.Ref) <= 256 && n.Frame == "main" && n.Visibility == "in_viewport" && len(*n.Name) <= 1024
	}
	seen := map[string]bool{}
	for _, list := range [][]bestBuyNode{snap.Refs, snap.ContentRefs} {
		for _, n := range list {
			if n.Ref == "" || seen[n.Ref] {
				return BestBuyObservation{}, errors.New("missing or duplicate node reference")
			}
			seen[n.Ref] = true
		}
	}
	skuCount := 0
	for _, n := range snap.ContentRefs {
		if eligible(n) && n.Role == "statictext" && *n.Name == sku {
			skuCount++
		}
	}
	if skuCount != 1 {
		if skuCount > 1 {
			out.IdentityStatus = "ambiguous"
		}
		return out, nil
	}
	// A single visible SKU in an incomplete snapshot is useful as a literal
	// observation but cannot prove uniqueness in the omitted part of the page.
	if out.Complete {
		out.IdentityStatus = "observed"
	}
	collect := func(nodes []bestBuyNode, role, prefix string) BestBuyVisibleLabel {
		result := BestBuyVisibleLabel{Status: "unknown"}
		count := 0
		for _, n := range nodes {
			if !eligible(n) || n.Role != role || !strings.HasPrefix(*n.Name, prefix) || strings.TrimSpace(strings.TrimPrefix(*n.Name, prefix)) == "" {
				continue
			}
			count++
			result.Label = *n.Name
		}
		if count > 1 {
			result.Status = "ambiguous"
			result.Label = ""
		} else if count == 1 && out.Complete {
			result.Status = "observed"
		}
		return result
	}
	out.Shipping = collect(snap.Refs, "radio", "Shipping – ")
	out.Pickup = collect(snap.Refs, "radio", "Pickup – ")
	out.PickupStore = collect(snap.ContentRefs, "statictext", "Pickup at ")
	return out, nil
}
