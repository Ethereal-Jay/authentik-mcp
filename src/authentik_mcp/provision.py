"""Provision one restricted application. Publishing to the outpost is always last."""

from typing import Literal
from urllib.parse import urlsplit
from uuid import UUID

from fastmcp.exceptions import ToolError
from pydantic import BaseModel, ConfigDict, Field, field_validator

from .api import API, APPS, BINDINGS, FLOWS, GROUPS, OUTPOSTS, PROXIES, USERS, Record


def origin(value: str, *, https_only: bool = False) -> str:
    if not value.isascii() or any(c.isspace() or ord(c) < 32 for c in value):
        raise ValueError("Expected an ASCII HTTP(S) origin")
    url = urlsplit(value)
    if (
        not url.hostname
        or url.scheme not in ({"https"} if https_only else {"http", "https"})
        or url.path not in ("", "/")
        or url.port == 0
        or url.netloc.endswith(":")
        or any(c in value for c in "@?#\\%*")
    ):
        raise ValueError("Expected an origin without credentials, path, query or fragment")
    return f"{url.scheme}://{url.netloc.lower()}"


class ProxySpec(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True, str_min_length=1)
    name: str
    slug: str = Field(pattern=r"^[a-z0-9_-]{1,50}$")
    external_host: str
    internal_host: str
    principal_type: Literal["user", "group"]
    principal: str = Field(description="Exact username or group name")
    outpost: str = "authentik Embedded Outpost"
    authorization_flow: str = "default-provider-authorization-implicit-consent"
    invalidation_flow: str = "default-provider-invalidation-flow"

    @field_validator("external_host")
    @classmethod
    def https_origin(cls, value: str) -> str:
        return origin(value, https_only=True)

    @field_validator("internal_host")
    @classmethod
    def upstream(cls, value: str) -> str:
        return origin(value)


def require_match(row: Record, expected: Record, kind: str) -> None:
    if any(key not in row or row[key] != value for key, value in expected.items()):
        raise ToolError(f"{kind} differs from the requested configuration. Inspect it manually.")


async def verify_binding(api: API, binding: Record) -> None:
    rows = await api.matches(BINDINGS, target=binding["target"])
    if not rows:
        raise ToolError("Missing access binding. Refusing to publish.")
    require_match(rows[0], {**binding, "expiring": False}, "Access binding")


async def resolve_flow(api: API, slug: str, designation: str) -> str:
    flow = await api.resolve(FLOWS, "slug", slug)
    require_match(flow, {"designation": designation}, "Flow")
    return flow["pk"]


async def provision(api: API, spec: ProxySpec, *, apply: bool) -> Record:
    user = spec.principal_type == "user"
    principal = await api.resolve(
        USERS if user else GROUPS, "username" if user else "name", spec.principal
    )
    if user:
        require_match(principal, {"is_active": True}, "User")
    binding = {
        "user": principal["pk"] if user else None,
        "group": None if user else principal["pk"],
        "policy": None,
        "enabled": True,
        "negate": False,
        "dry_run": False,
        "failure_result": False,
        "order": 0,
    }
    provider = {
        "mode": "proxy",
        "name": f"Proxy for {spec.slug}",
        "external_host": spec.external_host,
        "internal_host": spec.internal_host,
        "internal_host_ssl_validation": True,
        "skip_path_regex": "",
        "authorization_flow": await resolve_flow(api, spec.authorization_flow, "authorization"),
        "invalidation_flow": await resolve_flow(api, spec.invalidation_flow, "invalidation"),
    }
    app = {"slug": spec.slug, "name": spec.name, "policy_engine_mode": "all"}
    outpost = await api.resolve(OUTPOSTS, "name", spec.outpost)
    require_match(outpost, {"type": "proxy"}, "Outpost")
    outpost_path = f"{OUTPOSTS}{UUID(outpost['pk'])}/"
    apps = await api.matches(APPS, slug=spec.slug)
    by_host = await api.matches(PROXIES, external_host__iexact=spec.external_host)
    by_name = await api.matches(PROXIES, name__iexact=provider["name"])
    report = {
        "spec": spec.model_dump(),
        "principal_id": principal["pk"],
        "outpost_id": outpost["pk"],
    }
    if apps or by_host or by_name:
        if not (apps and by_host and by_name and by_host[0]["pk"] == by_name[0]["pk"]):
            raise ToolError(
                "Existing slug, host or provider name. Inspect partial setup before retrying."
            )
        require_match(by_host[0], provider, "Provider")
        require_match(apps[0], {**app, "provider": by_host[0]["pk"]}, "Application")
        await verify_binding(api, {**binding, "target": apps[0]["pk"]})
        if by_host[0]["pk"] not in outpost["providers"]:
            raise ToolError("Existing provider is not on the requested outpost. Inspect manually.")
        return {**report, "status": "unchanged", "provider_id": by_host[0]["pk"]}

    if not apply:
        return {
            **report,
            "status": "planned",
            "actions": [
                "create unlinked application",
                "bind and verify principal",
                "create proxy provider",
                "link and verify application",
                "add provider to outpost",
            ],
        }

    # No transactional API across these resources. Never adopt or delete partial state.
    stage = "create application"
    try:
        created = await api.request("POST", APPS, json=app)
        require_match(created, {**app, "provider": None}, "New application")
        binding["target"] = created["pk"]
        stage = "restrict application"
        await api.request("POST", BINDINGS, json=binding)
        await verify_binding(api, binding)

        stage = "create provider"
        proxy = await api.request("POST", PROXIES, json=provider)
        require_match(proxy, provider, "New provider")
        provider_id = proxy["pk"]
        stage = "link provider"
        app_path = f"{APPS}{spec.slug}/"
        await api.request("PATCH", app_path, json={"provider": provider_id})
        linked = await api.request("GET", app_path)
        require_match(linked, {**app, "pk": created["pk"], "provider": provider_id}, "Application")
        await verify_binding(api, binding)

        # PATCH replaces this many-to-many field, so never reuse the preflight list.
        stage = "publish and verify outpost"
        current = await api.request("GET", outpost_path)
        require_match(current, {"type": "proxy", "name": spec.outpost}, "Outpost")
        if set(current["providers"]) != set(outpost["providers"]):
            raise ToolError("Outpost membership changed during provisioning.")
        members = [*current["providers"], provider_id]
        await api.request("PATCH", outpost_path, json={"providers": members})
        verified = await api.request("GET", outpost_path)
        if set(verified["providers"]) != set(members):
            raise ToolError("Outpost membership verification failed.")
    except (ToolError, KeyError, TypeError) as exc:
        reason = str(exc) if isinstance(exc, ToolError) else "Unexpected API response."
        raise ToolError(
            f"Failed at {stage}: {reason} Check {spec.slug}, its binding, provider and outpost "
            "before retrying; writes may have succeeded."
        ) from None
    return {
        **report,
        "status": "created",
        "application_id": created["pk"],
        "provider_id": provider_id,
    }
