# Best Buy fulfillment demo

This development example checks Best Buy's reported fulfillment fields for a
particular product and location. It uses a public, undocumented endpoint observed
from the site and does not require an API key. The endpoint and its behavior may
change or become unavailable.

The source is not a ready-to-run release: a new installation must independently
configure, discover, build, validate and promote its own workflow. The composite
policy requires direct Cua on macOS and refuses the Spaces browser runtime; its
controlled fixture was exercised on macOS Apple Silicon only.

Provide all three inputs as strings:

| Field | Meaning |
|---|---|
| `sku` | Seven-digit Best Buy SKU for the exact product. |
| `zip` | Five-digit ZIP used for the shipping destination; leading zeroes are allowed. |
| `store` | Numeric Best Buy store ID, one to six digits, without a leading zero. |

The ZIP and store ID are independent request parameters: the ZIP controls the
shipping destination, and the store ID selects the location checked for pickup
and store inventory. The workflow does not search for products or automatically
select a nearby store. Confirm that the returned store name and ZIP match the
intended location.

Once an owner has configured and selected a validated version, an MCP client can
use `workflow_run` and then `job_get`. Replace the placeholders below with the
account and workflow identifiers configured in that installation and with valid
input strings:

```json
{
  "account_id": "<configured-account>",
  "workflow_name": "<selected-workflow>",
  "input": {"sku": "<seven-digit-sku>", "zip": "<five-digit-zip>", "store": "<store-id>"}
}
```

A completed job includes the projected provider response. The saved source is
ordinary agent-authored Go in [`workflow.go`](workflow.go); Toolify opens an
owned browser on each run and checks a fresh protected observation. It is not a
browser-free Go HTTP request.

The leading `//go:build ignore` line in `workflow.go` keeps the standalone
`main` program out of the repository's package build. Remove that line and its
following blank line before submitting the source to `workflow.create`;
otherwise Toolify's directory-based build excludes the file. The controlled
composite fixture performs this removal when preparing its test source.

The relevant output fields have different meanings:

- `instore_inventory_available` is the provider's reported inventory flag for
  the specified store and new-item condition. It is a point-in-time indication,
  not a count, reservation, or guarantee that an item is on the shelf.
- `pickup_eligible` indicates the provider's pickup eligibility. It is not
  proof of physical inventory at the selected store; it can be true when the
  inventory flag is false.
- `shipping_eligible` indicates the provider's shipping eligibility for the
  specified destination ZIP. It does not establish local store stock.
- `store_name` and `store_zip` identify the returned store; compare them with
  the intended location. `condition` and `shipping_condition` are checked as
  `NEW` for this version.

The policy requires the returned SKU and location to match the admitted input,
and requires exactly one pickup and shipping record and one availability entry
in each. Missing, conflicting, changed, or unsupported results fail the
workflow and should be reported as unknown; they do not mean out of stock.
Store availability and shipping options can change between requests.

Toolify's comparison uses independent protected DOM projections of a
browser-rendered JSON response. It validates the tested cases and exact
input/output binding; it does not prove provider accuracy, a successful future
request, a reservation, HTTP status, or that the rendered content was
unobscured. The scope of prior development observations, the controlled fixture,
and the incomplete supplemental run are documented in [Best Buy fulfillment
discovery](../../docs/bestbuy-stock-discovery.md).
