"""HTTP boundary. Never return upstream headers, error bodies or full objects to MCP."""

from typing import Any

import httpx
from fastmcp.exceptions import ToolError

APPS = "core/applications/"
USERS = "core/users/"
GROUPS = "core/groups/"
FLOWS = "flows/instances/"
PROXIES = "providers/proxy/"
OUTPOSTS = "outposts/instances/"
BINDINGS = "policies/bindings/"

FIELDS = {
    APPS: ("pk", "name", "slug", "provider", "policy_engine_mode"),
    USERS: ("pk", "username", "is_active"),
    GROUPS: ("pk", "name"),
    FLOWS: ("pk", "name", "slug", "designation"),
    PROXIES: ("pk", "name", "mode", "external_host", "assigned_application_slug"),
    OUTPOSTS: ("pk", "name", "type", "providers"),
    BINDINGS: ("pk", "target", "user", "group", "policy", "enabled", "negate", "dry_run", "order"),
}

Record = dict[str, Any]


class API:
    def __init__(self, client: httpx.AsyncClient):
        self.client = client

    async def request(self, method: str, path: str, **kwargs) -> Record:
        try:
            response = await self.client.request(method, path, **kwargs)
        except httpx.HTTPError:
            raise ToolError(
                f"{method} {path}: connection failed. Check TLS and connectivity."
            ) from None
        if not response.is_success:
            raise ToolError(f"{method} {path}: authentik returned HTTP {response.status_code}.")
        try:
            data = response.json()
        except ValueError:
            data = None
        if not isinstance(data, dict):
            raise ToolError("Expected an authentik JSON object. Check the API base URL.")
        return data

    async def page(self, resource: str, page: int = 1, **filters) -> Record:
        params = {"page": page, "page_size": 50, **filters}
        data = await self.request("GET", resource, params=params)
        rows, pagination = data.get("results"), data.get("pagination")
        if not (
            isinstance(rows, list)
            and all(isinstance(row, dict) and row.get("pk") is not None for row in rows)
            and isinstance(pagination, dict)
            and isinstance(pagination.get("next"), int)
            and pagination["next"] in (0, page + 1)
        ):
            raise ToolError(f"Invalid authentik page for {resource}.")
        return data

    async def listing(self, resource: str, page: int, **filters) -> Record:
        data = await self.page(resource, page, **filters)
        return {
            "results": [{key: row.get(key) for key in FIELDS[resource]} for row in data["results"]],
            "next_page": data["pagination"]["next"] or None,
        }

    async def matches(self, resource: str, **filters) -> list[Record]:
        """Only accept unique, complete filtered lookups during provisioning."""
        data = await self.page(resource, **filters)
        if data["pagination"]["next"] or len(data["results"]) > 1:
            raise ToolError(f"Ambiguous {resource} lookup. Inspect the matching records.")
        return data["results"]

    async def resolve(self, resource: str, field: str, value: str) -> Record:
        key = f"{field}__iexact" if resource == OUTPOSTS else field
        rows = await self.matches(resource, **{key: value})
        if not rows or rows[0].get(field) != value:
            raise ToolError(
                f"No exact {resource} match for {field}. Check spelling and permissions."
            )
        return rows[0]
