"""FastMCP entry point. One authentik service identity per server process."""

import argparse
import asyncio
import json
import os
from contextlib import asynccontextmanager
from typing import Annotated, Literal
from uuid import UUID

import httpx
from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from fastmcp.server.auth.providers.jwt import StaticTokenVerifier
from pydantic import Field, StrictBool

from .api import API, APPS, BINDINGS, FLOWS, GROUPS, OUTPOSTS, PROXIES, USERS, Record
from .provision import ProxySpec, origin, provision

Page = Annotated[int, Field(ge=1)]
Query = Annotated[str, Field(min_length=1, max_length=150)]
READ = {"readOnlyHint": True}


def build_server(
    url: str,
    token: str,
    *,
    routes: dict[str, str] | None = None,
    gateway_token: str | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> FastMCP:
    base_url = origin(url, https_only=True) + "/api/v3/"
    if not token.strip():
        raise ValueError("Missing AUTHENTIK_TOKEN")
    allowed = {
        origin(external, https_only=True): origin(internal)
        for external, internal in (routes or {}).items()
    }
    auth = None
    if gateway_token is not None:
        if len(gateway_token.strip()) < 32 or gateway_token == token:
            raise ValueError("Set a separate MCP_BEARER_TOKEN of at least 32 characters")
        auth = StaticTokenVerifier(tokens={gateway_token: {"client_id": "gateway", "scopes": []}})
    mcp = FastMCP("authentik", auth=auth, mask_error_details=True)
    write_lock = asyncio.Lock()

    @asynccontextmanager
    async def session():
        async with httpx.AsyncClient(
            base_url=base_url,
            headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
            timeout=15,
            transport=transport,
            follow_redirects=False,
            trust_env=False,
        ) as client:
            yield API(client)

    @mcp.tool(annotations=READ)
    async def list_applications(page: Page = 1, search: Query | None = None) -> Record:
        """List applications, slugs and associated provider IDs. Follow next_page until null."""
        async with session() as api:
            return await api.listing(APPS, page, **({"search": search} if search else {}))

    @mcp.tool(annotations=READ)
    async def list_proxy_providers(page: Page = 1) -> Record:
        """List proxy providers, external hosts and assigned applications."""
        async with session() as api:
            return await api.listing(PROXIES, page)

    @mcp.tool(annotations=READ)
    async def list_outposts(page: Page = 1) -> Record:
        """List outpost names, types and provider memberships without config or tokens."""
        async with session() as api:
            return await api.listing(OUTPOSTS, page)

    @mcp.tool(annotations=READ)
    async def list_flows(
        designation: Literal["authorization", "invalidation"], page: Page = 1
    ) -> Record:
        """Find provider flow slugs by designation."""
        async with session() as api:
            return await api.listing(FLOWS, page, designation=designation)

    @mcp.tool(annotations=READ)
    async def find_users(search: Query, page: Page = 1) -> Record:
        """Search for usernames, user IDs and active status."""
        async with session() as api:
            return await api.listing(
                USERS, page, search=search, include_groups=False, include_roles=False
            )

    @mcp.tool(annotations=READ)
    async def find_groups(search: Query, page: Page = 1) -> Record:
        """Search for group names and IDs without returning membership lists."""
        async with session() as api:
            return await api.listing(GROUPS, page, search=search, include_users=False)

    @mcp.tool(annotations=READ)
    async def list_access_bindings(application_id: UUID, page: Page = 1) -> Record:
        """Inspect direct bindings using an application pk from list_applications."""
        async with session() as api:
            return await api.listing(BINDINGS, page, target=str(application_id))

    @mcp.tool(annotations={"destructiveHint": False, "idempotentHint": True})
    async def create_proxy_application(spec: ProxySpec, apply: StrictBool = False) -> Record:
        """Preview a new proxy restricted to one user or group. Apply only for an allowed route.

        Accept HTTP(S) origins and flow slugs. Existing matching configurations are a no-op;
        conflicting or incomplete configurations require manual inspection.
        """
        permitted = allowed.get(spec.external_host) == spec.internal_host
        if apply and not permitted:
            raise ToolError("Writes disabled for this route. Check AUTHENTIK_ALLOWED_ROUTES.")
        async with write_lock, session() as api:
            result = await provision(api, spec, apply=apply)
            return {**result, "apply_allowed": permitted}

    return mcp


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the authentik MCP server")
    parser.add_argument("--http", action="store_true", help="Serve Streamable HTTP on loopback")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()
    try:
        routes = json.loads(os.environ.get("AUTHENTIK_ALLOWED_ROUTES", "{}"))
        if not isinstance(routes, dict) or not all(isinstance(v, str) for v in routes.values()):
            parser.error(
                "AUTHENTIK_ALLOWED_ROUTES must be a JSON object mapping origins to origins"
            )
        server = build_server(
            os.environ["AUTHENTIK_URL"],
            os.environ["AUTHENTIK_TOKEN"],
            routes=routes,
            gateway_token=os.environ["MCP_BEARER_TOKEN"] if args.http else None,
        )
    except KeyError as exc:
        parser.error(f"Missing environment variable {exc.args[0]}")
    except ValueError as exc:
        parser.error(str(exc))
    if args.http:
        server.run(transport="http", host="127.0.0.1", port=args.port, stateless_http=True)
    else:
        server.run(transport="stdio", show_banner=False)
