# authentik-mcp

Manage [authentik](https://goauthentik.io/) proxy applications from an MCP client.
This independent FastMCP server uses the v3 REST API with a service account. It does
not require the Enterprise agent or give the model the authentik token.

The first release targets the [2026.11 API](https://github.com/goauthentik/authentik/blob/version-2026.11/schema.yml).
Tests use a simulated authentik API. Validate with a disposable application before
using it on a production outpost.

## Run locally

Install [uv](https://docs.astral.sh/uv/) and clone the repository. From its root:

```sh
uv sync --locked
export AUTHENTIK_URL=https://sso.example.org
# Supply AUTHENTIK_TOKEN through your environment or secret manager.
uv run --locked authentik-mcp
```

The default transport is stdio. Configure an MCP client to launch the server with
the two variables above in its environment:

```json
{
  "mcpServers": {
    "authentik": {
      "command": "uv",
      "args": ["--directory", "/absolute/path/to/authentik-mcp", "run", "--locked", "authentik-mcp"]
    }
  }
}
```

Use an HTTPS origin without `/api/v3/`. The server verifies TLS, ignores HTTP proxy
environment variables, and does not follow redirects. The API token must be an
authentik API token, not an app password.

### Local gateway

For a gateway on the same host, set `MCP_BEARER_TOKEN` to a separate random secret
of at least 32 characters, then run:

```sh
uv run --locked authentik-mcp --http --port 8000
```

Connect to `http://127.0.0.1:8000/mcp` using Streamable HTTP and
`Authorization: Bearer <MCP_BEARER_TOKEN>`. All clients use the same authentik
identity. Restrict this connector to trusted operators at the gateway. Use separate
processes and credentials for different permission sets.

## Tools

| Tool | Purpose |
| --- | --- |
| `list_applications` | Application names, slugs, IDs and associated provider IDs; optional `search` |
| `list_proxy_providers` | Proxy modes, external URLs and application slugs |
| `list_outposts` | Outpost names, types and provider IDs |
| `list_flows` | Flow slugs for `authorization` or `invalidation` |
| `find_users` / `find_groups` | Search for a username or group name |
| `list_access_bindings` | Direct bindings for an `application_id` (application `pk`) |
| `create_proxy_application` | Preview or create a proxy restricted to one user or group |

Read tools accept `page` starting at 1. Pass the returned `next_page` until it is
`null`. For read access, grant view permissions for the objects queried. For
provisioning, the account needs visibility into all relevant applications,
proxy providers, outposts, flows, users or groups, and policy bindings, plus:

- Add and change application
- Add proxy provider
- Add policy binding
- Change the selected proxy outpost

Object visibility matters: a hidden conflicting provider or binding cannot be
detected by a preflight query. No delete permission is needed.

## Provision a restricted proxy

Invoke `create_proxy_application` with these arguments:

```json
{
  "spec": {
    "name": "Workbench",
    "slug": "workbench",
    "external_host": "https://workbench.example.org",
    "internal_host": "http://10.0.0.20:8080",
    "principal_type": "user",
    "principal": "alex"
  },
  "apply": false
}
```

For a group, set `principal_type` to `group` and use its exact name. The optional
`outpost` defaults to `authentik Embedded Outpost`. Override `authorization_flow`
and `invalidation_flow` with flow slugs if your instance uses custom flows.

**Writes are disabled by default.** To permit this route, configure the server
environment before starting it:

```sh
export AUTHENTIK_ALLOWED_ROUTES='{"https://workbench.example.org":"http://10.0.0.20:8080"}'
```

Review the resolved principal and outpost IDs. Repeat with `"apply": true` to
provision. The allowlist limits origins; a trusted caller still chooses the
principal, flows and outpost. The server creates an unlinked application, binds
and verifies the principal, creates and links the provider, then rechecks access
before adding the provider to the outpost. It leaves DNS, TLS termination and
external reverse proxies to their respective operators.

An exact repeat returns `unchanged`. Conflicts stop the operation. The v3 API
does not provide a transaction across these objects. After an error, inspect
the slug, provider `Proxy for <slug>`, binding and outpost before retrying.
Partial resources are not automatically deleted or adopted. Use one writer per
outpost: membership updates replace the list and another writer can race the
final read and PATCH. Verify access with both an allowed and a denied account.

## Development

```sh
uv sync --locked
uv run ruff check .
uv run ruff format --check .
uv run pytest -q
```

Tests exercise MCP calls, HTTP authentication, preview, idempotency, conflict
handling and partial failures without contacting a live identity provider.
