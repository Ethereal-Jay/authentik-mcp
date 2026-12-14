import json
from uuid import UUID

import httpx
import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError

from authentik_mcp.server import build_server

URL = "https://sso.example.org"
SPEC = {
    "name": "Workbench",
    "slug": "workbench",
    "external_host": "https://workbench.example.org",
    "internal_host": "http://10.0.0.20:8080",
    "principal_type": "user",
    "principal": "alex",
}
ROUTES = {SPEC["external_host"]: SPEC["internal_host"]}
TOOL = "create_proxy_application"
APP_ID = str(UUID(int=1))
OUTPOST_ID = str(UUID(int=2))
GROUP_ID = str(UUID(int=3))


def page(rows, next_page=0):
    return httpx.Response(200, json={"pagination": {"next": next_page}, "results": rows})


class FakeAuthentik:
    """Stateful v3 fixture behind a real MCP client/server session."""

    def __init__(self):
        self.writes = []
        self.apps = []
        self.bindings = []
        self.proxies = []
        self.outpost = {
            "name": "authentik Embedded Outpost",
            "pk": OUTPOST_ID,
            "type": "proxy",
            "providers": [12, 35],
            "config": {"token": "private-value"},
        }
        self.binding_override = {}
        self.concurrent_edit = False

    def __call__(self, request):
        assert request.headers["authorization"] == "Bearer test-api-key"
        assert str(request.url).startswith(URL + "/api/v3/")
        path = request.url.path.removeprefix("/api/v3/")
        query = request.url.params
        if request.method == "GET":
            if path == "core/users/":
                return page([{"pk": 42, "username": "alex", "is_active": True}])
            if path == "core/groups/":
                return page([{"pk": GROUP_ID, "name": "engineering"}])
            if path == "flows/instances/":
                kind = "authorization" if "authorization" in query["slug"] else "invalidation"
                pk = str(UUID(int=4 if kind == "authorization" else 5))
                return page([{"pk": pk, "slug": query["slug"], "designation": kind}])
            if path == "outposts/instances/":
                return page([self.outpost])
            if path == f"outposts/instances/{OUTPOST_ID}/":
                if self.concurrent_edit:
                    self.outpost["providers"].append(99)
                return httpx.Response(200, json=self.outpost)
            if path == "core/applications/":
                return page(self.apps)
            if path == "core/applications/workbench/":
                return httpx.Response(200, json=self.apps[0])
            if path == "providers/proxy/":
                return page(self.proxies)
            if path == "policies/bindings/":
                assert query["target"] == APP_ID
                return page(self.bindings)
        body = json.loads(request.content)
        self.writes.append((request.method, path))
        if path == "core/applications/":
            assert not body.get("provider")
            self.apps.append({**body, "pk": APP_ID, "provider": None})
            return httpx.Response(201, json=self.apps[0])
        if path == "policies/bindings/":
            assert body["target"] == APP_ID
            self.bindings.append(
                {**body, "pk": str(UUID(int=6)), "expiring": False, **self.binding_override}
            )
            return httpx.Response(201, json=self.bindings[0])
        if path == "providers/proxy/":
            self.proxies.append({**body, "pk": 68})
            return httpx.Response(201, json=self.proxies[0])
        if path == "core/applications/workbench/":
            self.apps[0].update(body)
            return httpx.Response(200, json=self.apps[0])
        if path == f"outposts/instances/{OUTPOST_ID}/":
            assert body == {"providers": [12, 35, 68]}
            self.outpost.update(body)
            return httpx.Response(200, json=self.outpost)
        raise AssertionError(request.url)


def connect(handler, routes=None):
    return Client(
        build_server(URL, "test-api-key", routes=routes, transport=httpx.MockTransport(handler))
    )


async def test_default_preview_and_no_permission_to_write():
    fake = FakeAuthentik()
    async with connect(fake) as client:
        result = await client.call_tool(TOOL, {"spec": SPEC})
        assert result.data["status"] == "planned"
        assert not result.data["apply_allowed"]
        with pytest.raises(ToolError, match="Writes disabled"):
            await client.call_tool(TOOL, {"spec": SPEC, "apply": True})
        assert not fake.writes


@pytest.mark.parametrize(
    ("kind", "principal", "pk"), [("user", "alex", 42), ("group", "engineering", GROUP_ID)]
)
async def test_restricted_publish_and_idempotent_retry(kind, principal, pk):
    fake = FakeAuthentik()
    args = {"spec": {**SPEC, "principal_type": kind, "principal": principal}, "apply": True}
    async with connect(fake, ROUTES) as client:
        assert (await client.call_tool(TOOL, args)).data["status"] == "created"
        assert fake.bindings[0][kind] == pk
        assert fake.proxies[0]["mode"] == "proxy"
        assert fake.apps[0]["provider"] == 68
        assert fake.outpost["providers"] == [12, 35, 68]
        assert (await client.call_tool(TOOL, args)).data["status"] == "unchanged"
        fake.proxies[0]["skip_path_regex"] = ".*"
        with pytest.raises(ToolError, match="Provider differs"):
            await client.call_tool(TOOL, args)
        assert len(fake.writes) == 5


@pytest.mark.parametrize(
    "override", [{"negate": True}, {"user": 10}, {"enabled": False}, {"dry_run": True}]
)
async def test_binding_mismatch_never_links_or_publishes(override):
    fake = FakeAuthentik()
    fake.binding_override = override
    async with connect(fake, ROUTES) as client:
        with pytest.raises(ToolError, match="restrict application"):
            await client.call_tool(TOOL, {"spec": SPEC, "apply": True})
        assert not fake.proxies
        assert fake.apps[0]["provider"] is None
        assert fake.outpost["providers"] == [12, 35]


async def test_concurrent_outpost_change_is_not_overwritten():
    fake = FakeAuthentik()
    fake.concurrent_edit = True
    async with connect(fake, ROUTES) as client:
        with pytest.raises(ToolError, match="membership changed"):
            await client.call_tool(TOOL, {"spec": SPEC, "apply": True})
        assert fake.outpost["providers"] == [12, 35, 99]


async def test_redaction_and_pagination():
    async with connect(FakeAuthentik()) as client:
        assert "private-value" not in str((await client.call_tool("list_outposts", {})).content)
    async with connect(
        lambda req: page([{"pk": 42, "attributes": {"secret": "private"}}], 2)
    ) as client:
        result = await client.call_tool("find_users", {"search": "alex"})
        assert result.data["next_page"] == 2
        assert "attributes" not in result.data["results"][0]
    async with connect(lambda req: httpx.Response(403, text="private-value")) as client:
        with pytest.raises(ToolError, match="403") as exc:
            await client.call_tool("list_applications", {})
        assert "private-value" not in str(exc.value)


async def test_no_writes_for_other_upstream_or_ambiguous_lookup():
    fake = FakeAuthentik()
    async with connect(fake, ROUTES) as client:
        other = {**SPEC, "internal_host": "http://10.0.0.20:8081"}
        with pytest.raises(ToolError, match="Writes disabled"):
            await client.call_tool(TOOL, {"spec": other, "apply": True})
        assert not fake.writes
    async with connect(lambda req: page([{"pk": 42}, {"pk": 43}]), ROUTES) as client:
        with pytest.raises(ToolError, match="Ambiguous"):
            await client.call_tool(TOOL, {"spec": SPEC, "apply": True})


async def test_http_requires_separate_bearer():
    with pytest.raises(ValueError, match="separate"):
        build_server(URL, "a" * 40, gateway_token="a" * 40)
    server = build_server(URL, "api-key", gateway_token="b" * 40)
    app = server.http_app(stateless_http=True)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1"
        ) as http,
    ):
        assert (await http.post("/mcp")).status_code == 401
        response = await http.post(
            "/mcp",
            headers={
                "Authorization": "Bearer " + "b" * 40,
                "Accept": "application/json, text/event-stream",
            },
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
        )
        assert response.status_code == 200
        assert TOOL in response.text
