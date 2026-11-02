# Open-Meteo weather workflows

These two agent-authored Go sources look up a place and then get its weather from
Open-Meteo. They are examples for Toolify's broker and protected JSON observation
validation. Source code alone is not an admitted, validated, or deployed tool.
The leading `//go:build ignore` line is only for keeping both standalone `main`
programs out of the repository's package build. Remove that line and its following
blank line before submitting either source to `workflow.create`; otherwise the
directory-based workflow build excludes the file.

Use the two workflows in sequence:

1. **Geocoding** (`geocode.go`, operation `weather.geocode`) accepts an object
   such as `{"city":"Boston"}`. It returns `{"results":[...]}` containing only
   the provider's top suggestion, with its name, latitude, longitude and available
   region and country. It returns an error when there are no results. Confirm the
   suggested name, region and country match the intended place before proceeding.
   One suggestion does not establish uniqueness or show other matching places;
   ask for clarification if the intended place is uncertain.
2. **Forecast** (`forecast.go`, operation `weather.forecast`) accepts the chosen
   coordinates as decimal strings, for example
   `{"latitude":"42.35843","longitude":"-71.05977"}`. It returns the
   provider's latitude, longitude, timezone, current temperature and weather
   code, and two days of daily high, low and weather code, with unit objects.
   Temperature is requested in Fahrenheit and the local timezone is selected
   automatically. The source checks the first forecast date against the host
   clock using the provider's reported `utc_offset_seconds`, then checks the
   following date. Convert returned coordinate numbers to decimal strings when
   passing them to the second workflow.

Both sources use one unauthenticated, read-only brokered GET. Geocoding requests
`name`, `count=1`, `language=en`, and `format=json`. The single-result limit
keeps these example JSON responses within the Cua semantic text bound; larger
responses may still be refused. Forecast requests the two
coordinates, `current=temperature_2m,weather_code`,
`daily=temperature_2m_max,temperature_2m_min,weather_code`, `timezone=auto`,
`forecast_days=2`, and `temperature_unit=fahrenheit`. Each operation needs its
own browser environment and JSON outcome policy: the policy binds an endpoint,
the fixed query and the input-derived query to a protected browser observation,
and projects the fields the Go program emits. The volatile provider generation
time is excluded. The workflows are independently created, built, and validated
with fresh protected browser snapshots and distinct inputs before they can be run;
the caller coordinates the two steps.

The [JSON projection fixture](../jsonprojection/) exercises this validation
mechanism with an owned loopback provider, including rejected altered values,
wrong query inputs and duplicate keys. With the pinned toolchain and the browser
prerequisites installed as described in the main README, build the test service
and run the verifier from the repository root:

```sh
work/tools/go/bin/go build -o work/workflow-json-outcomes ./cmd/workflow
work/venv/bin/python scripts/verify_json_outcomes.py
```

The verifier creates isolated state and loopback services; it requires a working
Cua browser and desktop permissions. Its controlled result does not establish that
the Open-Meteo workflows have passed live validation or are available through a
particular MCP connection.

The normal `make test-python` suite also runs deterministic forecast-date tests
and a separate loopback broker fixture for both example sources. It needs the
Go compiler selected by `GO`, or the pinned compiler installed on `PATH`; it
does not require Cua or contact the public provider. The forecast test also
checks Toolify source admission and saved-code execution in the macOS sandbox.
On Linux that sandbox check is reported as skipped unless
`WORKFLOW_LINUX_SANDBOX_TEST=1` and the
[Linux sandbox prerequisites](../../docs/linux-execution-sandbox.md) are
provisioned; the other controlled source checks still run. A skip does not
verify the Linux sandbox.

The protected browser snapshot and Go run are separate observations of the same
provider, not an independent weather measurement. Results can change between
observation and validation or become stale after a run; a mismatch requires a
fresh capture and investigation. Provider availability, ambiguous locations,
provider response changes and forecast accuracy remain outside this example's
validation guarantee.

The date check trusts the provider's bounded UTC offset and the host clock; it
does not independently verify the timezone name, offset, or observation
freshness within the day. Open-Meteo documents that its returned offset is fixed
at request time for the response, including across daylight-saving transitions;
see the [provider's API documentation](https://open-meteo.com/en/docs). A
missing, noninteger or out-of-range offset fails closed. The offset is used for
validation and is not included in the projected workflow output.
