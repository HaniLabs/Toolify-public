# Best Buy fulfillment discovery and workflow

A local development installation validated and promoted a browser-based Best Buy
fulfillment demo on 2026-10-27. The workflow accepts a seven-digit SKU, a
five-digit delivery ZIP, and a numeric Best Buy store ID as strings. It is not
installed or promoted automatically when this repository is cloned; see the
[example guide](../examples/bestbuy-fulfillment/README.md) for its contract.

The source is an undocumented fulfillment endpoint observed from the public
Best Buy page. The saved Go program requests bounded Cua navigation and a
protected structural JSON observation; it does not receive a browser token,
raw URL authority, or direct network access. The coordinator constructs the
request from a fixed query template, binds repeated SKU and location inputs,
and independently reprojects protected DOM observations. It checks returned
identifiers, condition, and bounded record counts. Structural observation does
not establish HTTP status, an unobscured visual rendering, provider accuracy,
or future inventory. Best Buy may change or restrict its endpoint.

The composite policy uses direct Cua on macOS and refuses the Spaces browser
runtime. The controlled fixture has been exercised on macOS Apple Silicon; it
does not establish composite-policy support on Linux, Windows or macOS Intel.

The recorded live development run validated two distinct product inputs and
completed MCP jobs for them. The returned inventory and pickup fields differed
between the cases; they are point-in-time provider responses, not guarantees
about current stock or a reservation. These observations do not establish that
any particular public release or a future request will produce the same result.

An owned loopback Cua/Go fixture passed during local development, including
refusals for forged output, wrong input binding, and wrong-SKU evidence. The
private local report does not identify a source commit or binary digest and does
not certify a release candidate. A separate supplemental run passed two
additional negative checks but did not finish its held-out job: it reported
`Cua browser window unavailable; check platform permissions` during concurrent
activity. That supplemental result is incomplete and is not a passing run.
Private local reports and state are not included in source distributions.

Earlier product-page discovery showed why the structural JSON path was needed.
The Cua semantic snapshot exceeded its node budget and placed product identity
and fulfillment controls in different collections; other captures omitted
controls or hit a CDP frame error. Neither a missing control nor a generic
`Add to Cart` button establishes stock. Incomplete, conflicting, unavailable,
or changed responses must be reported as unknown or failed, not out of stock.

Best Buy's [official developer API documentation](https://bestbuyapis.github.io/api-documentation/)
describes a separate key-based API and store-specific queries. This demo uses
the observed public browser endpoint and did not require an API key; it is not
an official API integration.
