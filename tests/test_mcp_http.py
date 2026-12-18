"""The MCP server over streamable HTTP, spoken at the wire: a client on an earlier
protocol version can initialize and call tools, and every tool call runs as the
caller its bearer names (the auth middleware's identity reaches the tool, also
when two callers share the server), never as the default principal."""
from __future__ import annotations

import json

import pytest
from starlette.testclient import TestClient

from duckicelake import mcp_server
from duckicelake.auth import AuthConfig, issue_token

_ACCEPT = "application/json, text/event-stream"


def _messages(r) -> list[dict]:
    """JSON-RPC messages of a response, plain JSON or an SSE stream."""
    if r.headers.get("content-type", "").startswith("application/json"):
        body = r.json()
        return body if isinstance(body, list) else [body]
    return [json.loads(line[5:]) for line in r.text.splitlines() if line.startswith("data:")]


class _Session:
    def __init__(self, client: TestClient, token: str | None, version: str) -> None:
        self.c, self.version, self.n = client, version, 0
        self.h = {"Accept": _ACCEPT, "Content-Type": "application/json",
                  **({"Authorization": f"Bearer {token}"} if token else {})}
        init = self.call("initialize", {
            "protocolVersion": version, "capabilities": {},
            "clientInfo": {"name": "wire-test", "version": "0"}})
        assert init["result"]["protocolVersion"] == version, init
        sid = self.last.headers.get("mcp-session-id")
        if sid:
            self.h["Mcp-Session-Id"] = sid
        self.h["MCP-Protocol-Version"] = version
        r = self.c.post("/mcp", headers=self.h,
                        json={"jsonrpc": "2.0", "method": "notifications/initialized"})
        assert r.status_code in (200, 202), r.text

    def call(self, method: str, params: dict) -> dict:
        self.n += 1
        self.last = self.c.post("/mcp", headers=self.h, json={
            "jsonrpc": "2.0", "id": self.n, "method": method, "params": params})
        assert self.last.status_code == 200, (self.last.status_code, self.last.text)
        return next(m for m in _messages(self.last) if m.get("id") == self.n)

    def tool(self, name: str, args: dict | None = None):
        res = self.call("tools/call", {"name": name, "arguments": args or {}})["result"]
        assert not res.get("isError"), res
        return json.loads(res["content"][0]["text"])


def _app(monkeypatch, auth: AuthConfig):
    monkeypatch.setattr(mcp_server, "load_auth_config", lambda: auth)
    cfg = mcp_server.MCPConfig()
    cfg.host = "127.0.0.1"
    server = mcp_server.build_server(cfg)

    @server.tool()
    def whoami() -> dict:
        """The caller this call runs as (test only)."""
        p, a = mcp_server.resolve_caller(cfg)
        return {"principal": p, "account": a}

    try:
        app = server.streamable_http_app(host=cfg.host)
    except TypeError:                           # mcp 1.x: the host was the constructor's
        app = server.streamable_http_app()
    app.add_middleware(mcp_server._AuthMiddleware)
    return cfg, app


@pytest.mark.parametrize("version", ["2025-06-18", "2025-11-25"])
def test_tool_calls_run_as_the_bearer_s_caller(monkeypatch, version):
    auth = AuthConfig(jwt_secret=b"test-secret-32-bytes-xxxxxxxxxxx",
                      clients={"c": {"secret": "s", "scope": "*", "roles": "", "account": ""}},
                      ttl_seconds=300, issuer="duckicelake")
    _, app = _app(monkeypatch, auth)
    alice = issue_token(auth, "alice@example.test", scope="*:r", account="acct-a")["access_token"]
    bob = issue_token(auth, "bob@example.test", scope="*:r", account="acct-b")["access_token"]
    with TestClient(app, base_url="http://127.0.0.1:8790") as client:
        a, b = _Session(client, alice, version), _Session(client, bob, version)
        tools = {t["name"] for t in a.call("tools/list", {})["result"]["tools"]}
        assert {"list_namespaces", "query", "query_result_set", "whoami"} <= tools
        for _ in range(2):                      # interleaved: no identity carries over
            assert a.tool("whoami") == {"principal": "alice@example.test", "account": "acct-a"}
            assert b.tool("whoami") == {"principal": "bob@example.test", "account": "acct-b"}
        r = client.post("/mcp", headers={"Accept": _ACCEPT, "Content-Type": "application/json"},
                        json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        assert r.status_code == 401


def test_auth_off_runs_as_the_default_principal(monkeypatch):
    cfg, app = _app(monkeypatch, AuthConfig(jwt_secret=b"x" * 32, clients={},
                                            ttl_seconds=300, issuer="duckicelake"))
    with TestClient(app, base_url="http://127.0.0.1:8790") as client:
        s = _Session(client, None, "2025-11-25")
        assert s.tool("whoami") == {"principal": cfg.default_principal, "account": None}


def test_a_foreign_host_header_is_refused(monkeypatch):
    """Bound to loopback, the server refuses a request naming another host
    (DNS-rebinding protection)."""
    _, app = _app(monkeypatch, AuthConfig(jwt_secret=b"x" * 32, clients={},
                                          ttl_seconds=300, issuer="duckicelake"))
    with TestClient(app, base_url="http://evil.example") as client:
        r = client.post("/mcp", headers={"Accept": _ACCEPT, "Content-Type": "application/json"},
                        json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                            "protocolVersion": "2025-11-25", "capabilities": {},
                            "clientInfo": {"name": "x", "version": "0"}}})
        assert r.status_code in (400, 403, 421), r.status_code
