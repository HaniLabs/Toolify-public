# Controlled saved-password fixture

This loopback fixture exists to verify real signed Cua Keyvault login separately
from the existing button-based authentication fixture. It is not a production
authentication service. Its expiry/status endpoints and optional provisioning
page are local test controls; do not expose its port through a tunnel or proxy.

A private JSON file supplies `username`, `password`, and `port`. Use
`fixture-alice` as the username and a freshly generated test password, never a
personal credential. Keep the configuration under `work/`, with directory mode
0700 and file mode 0600. Start it with:

```sh
work/venv/bin/python examples/keyvaultcatalog/server.py --config work/example-fixture/config.json
```

The ordinary `/login` form is empty. `/provision` is available only while
`provision.enabled` exists beside the config and prefills the generated test
credential for saving in a separately owned Chrome profile. Remove that marker
immediately after Chrome saves the password. This endpoint is intentionally a
temporary credential exposure to local clients; verify it returns HTTP 404 after
removing the marker. Do not use the provisioning page as evidence that Keyvault
delivered a password.

Successful login sets a ten-minute HttpOnly, SameSite=Strict cookie and redirects
to `/private`. `/api/whoami` verifies the identity independently of the form.
`/private/catalog?q=...` supplies the authenticated read operation for comparison
with an agent-authored Go workflow. `POST /fixture/expire` invalidates sessions.

Run the independent fixture check:

```sh
work/venv/bin/python scripts/verify_keyvault_fixture.py
```

It starts and stops its own private fixture and writes
`outputs/keyvault-fixture-checks.json`. It does not use Cua, access a vault or
establish password delivery.

## Login delivery boundary

This fixture supports controlled validation of the login coordination flow.
Use only an isolated browser profile and generated test credentials. Keep
operator configuration, provider state, capture receipts and run reports local
and out of source control. The operator-driven helpers require an already
configured local service, fixture and provider; their presence does not indicate
that a live login was completed.

The helpers require a caller-owned state directory that is private to its owner,
and an owner-token file with no group or other permissions. For newly created
paths, directory mode `0700` and owner-token file mode `0600` are safe guidance.
These permission bits alone do not establish protection against access-control
lists (ACLs), processes running as the same user, or unsafe ancestor
directories. Do not print the token or change permissions on unknown existing
state. Create private state and owner-token files outside the source tree before
using the helpers. Substitute the service and fixture's literal loopback origins
and the locations of those files; do not place token contents in a command:

These permission checks require POSIX and secure token reads require
`O_NOFOLLOW`; unsupported platforms, including Windows, are refused.

```sh
work/venv/bin/python scripts/keyvault_live_login.py prepare \
  --service-url http://127.0.0.1:SERVICE_PORT \
  --fixture-origin http://127.0.0.1:FIXTURE_PORT \
  --state-dir /path/to/private/keyvault-state \
  --owner-token-file /path/to/private/owner-token
```

Pass the same flags to each subsequent `keyvault_live_login.py` stage. Receipts
created by older versions without a service URL are refused; preserve them and
use a new isolated experiment rather than editing the receipt. The
`verify_keyvault_authenticated_go.py` helper uses the same service, state and
owner-token flags, but does not take `--fixture-origin`:

```sh
work/venv/bin/python scripts/verify_keyvault_authenticated_go.py \
  --service-url http://127.0.0.1:SERVICE_PORT \
  --state-dir /path/to/private/keyvault-state \
  --owner-token-file /path/to/private/owner-token \
  --preserve-file /path/to/existing/state-file \
  --product-binary /path/to/existing/product-binary
```

Repeat `--preserve-file` for each existing file whose contents must remain
unchanged. The product binary must already exist and be executable. Integration
verification scripts that launch Cua also require `WORKFLOW_KEYVAULT_CUA` to
name the intended Cua executable; set it to a local path without including
private deployment details here.

The authenticated Go verifier refuses to run until actual provider fill and
independent identity verification have succeeded. Approved password delivery
and authenticated Go validation remain incomplete. Synthetic responses and
fixture identity checks establish coordination boundaries only; they do not
establish real provider delivery or production identity verification.

The product requires explicit approval in the signed Cua interface, then a
separate identity check. It does not approve requests, print passwords, retry
uncertain operations, or treat a form fill as verified identity.
