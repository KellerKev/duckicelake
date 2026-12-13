"""Unit tests for the SMCP interface (no network, no live gov).

Skipped unless SMCP is importable (put the KellerKev/smcp checkout on
PYTHONPATH). Covers: the 4 governed tools register with the right schemas, the
caller's verified JWT `client_id` reaches a handler via the identity node +
contextvar, and the config is fail-closed against weak secrets.
"""
from __future__ import annotations

import secrets

import pytest

pytest.importorskip("smcp_server")   # SMCP not on PYTHONPATH -> skip this module

from smcp_config import SMCPConfig            # noqa: E402
from smcp_server import SMCPServer            # noqa: E402

from duckicelake.mcp_server import MCPConfig  # noqa: E402
from duckicelake import smcp_interface as si  # noqa: E402


def _cfg() -> SMCPConfig:
    """A valid 'Simple' (HS256) config with strong random secrets."""
    return SMCPConfig(
        node_id="duckicelake-test",
        api_key=secrets.token_urlsafe(24),
        secret_key=secrets.token_urlsafe(32),
        jwt_secret=secrets.token_urlsafe(32),
        kdf_salt=secrets.token_urlsafe(16),
    )


def test_registers_the_governed_tools():
    server, _ = si.build_server(smcp_cfg=_cfg(), mcp_cfg=MCPConfig())
    caps = server.node.capabilities
    assert set(caps) == {"list_namespaces", "list_tables", "describe_table", "query",
                         "query_result_set", "fetch_result_set"}
    assert set(caps["fetch_result_set"].parameters["required"]) == {
        "catalog", "namespace", "result_set_id"}
    # the query tool declares its params + required list
    qp = caps["query"].parameters
    assert set(qp["required"]) == {"catalog", "namespace", "table", "sql"}
    assert qp["sql"]["type"] == "string"


def test_caller_identity_reaches_the_handler():
    # A probe tool records resolve_principal(); the identity node must publish
    # the verified JWT client_id into the contextvar before dispatch.
    server, _ = si.build_server(smcp_cfg=_cfg(), mcp_cfg=MCPConfig())
    node = server.node
    seen = {}
    server.register_tool("probe", "probe", {},
                         lambda: seen.update(principal=si.resolve_principal()) or "ok")
    token = node.security.generate_jwt("alice", ["tool_invoke"])
    ok, res = node.authorize_and_invoke("probe", {}, token)
    assert ok and res == "ok"
    assert seen["principal"] == "alice"
    # contextvar is reset after the call (no leak to the next request)
    assert si.resolve_principal() == "smcp-guest"


def test_unauthenticated_call_is_refused():
    server, _ = si.build_server(smcp_cfg=_cfg(), mcp_cfg=MCPConfig())
    node = server.node
    server.register_tool("probe", "probe", {}, lambda: "ok")
    ok, res = node.authorize_and_invoke("probe", {}, None)   # no token
    assert ok is False


def test_config_is_fail_closed_on_weak_secret():
    weak = SMCPConfig(node_id="x", api_key="k", secret_key="short",
                      jwt_secret="short", kdf_salt="short")
    with pytest.raises(ValueError):
        SMCPServer(weak)


# ---- SMCP 4.0 --------------------------------------------------------------------------------
# A real server and client over a loopback WebSocket, configured from a TOML file the way
# the deployment is (DUCKICELAKE_SMCP_CONFIG): the server proves its identity key, each
# session has its own keys, and the caller the governed tools act as is the client id the
# handshake bound.

def _v4_toml(tmp_path, *, api_key, jwt_secret, extra_security="", shared=False):
    key = tmp_path / "smcp_identity.key"
    lines = ['node_id = "duckicelake-test"', f'api_key = "{api_key}"',
             f'jwt_secret = "{jwt_secret}"']
    if shared:   # a v3 shared secret as well (only needed while v3 is served)
        lines += [f'secret_key = "{secrets.token_urlsafe(32)}"',
                  f'kdf_salt = "{secrets.token_urlsafe(16)}"']
    lines += ["", "[security]", "allow_insecure_transit = true",
              f'identity_key_path = "{key}"', 'min_protocol = "4.0"', extra_security]
    path = tmp_path / "smcp.toml"
    path.write_text("\n".join(lines) + "\n")
    return path, key


def _talk(server, client_security, *, api_key, jwt_secret, client_id="agent-7", shared=None):
    """Connect a client to `server`, call the `probe` tool, return its result."""
    import asyncio

    import websockets
    from smcp_client import SMCPClient
    from smcp_config import SecurityConfig

    async def go():
        async with websockets.serve(server.handle_client, "127.0.0.1", 0) as ws:
            port = ws.sockets[0].getsockname()[1]
            client = SMCPClient(SMCPConfig(
                node_id=client_id, server_url=f"ws://127.0.0.1:{port}", api_key=api_key,
                jwt_secret=jwt_secret, **(shared or {}),
                security=SecurityConfig(allow_insecure_transit=True, **client_security)))
            await client.connect()
            try:
                return await client.invoke_tool("probe"), client
            finally:
                await client.disconnect()
    return asyncio.run(go())


def _v4_server(tmp_path, **kw):
    import smcp_v4
    api_key, jwt_secret = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    path, key = _v4_toml(tmp_path, api_key=api_key, jwt_secret=jwt_secret, **kw)
    server, cfg = si.build_server(smcp_cfg=SMCPConfig.load(config_file=str(path)),
                                  mcp_cfg=MCPConfig())
    server.register_tool("probe", "probe", {},
                         lambda: {"principal": si.resolve_principal()})
    return server, cfg, smcp_v4.public_hex(server.identity), key, api_key, jwt_secret


def test_v4_session_names_the_caller(tmp_path):
    pytest.importorskip("smcp_v4")
    server, cfg, pub, key, api_key, jwt_secret = _v4_server(tmp_path)
    assert server.v4_only and cfg.security.min_protocol == "4.0"
    assert oct(key.stat().st_mode & 0o777) == "0o600"          # made on first use, owner only
    result, client = _talk(server, {"server_public_keys": [pub], "min_protocol": "4.0"},
                           api_key=api_key, jwt_secret=jwt_secret)
    assert client.session is not None and client.session.server_key == pub
    assert result == {"principal": "agent-7"}                  # the handshake's client id
    assert si.resolve_principal() == "smcp-guest"              # nothing leaks past the call


def test_v4_only_refuses_v3_and_a_wrong_server_key(tmp_path):
    pytest.importorskip("smcp_v4")
    server, _cfg, pub, _key, api_key, jwt_secret = _v4_server(tmp_path, shared=True)
    v3 = {"secret_key": secrets.token_urlsafe(32), "kdf_salt": secrets.token_urlsafe(16)}
    with pytest.raises(Exception):
        _talk(server, {}, api_key=api_key, jwt_secret=jwt_secret, shared=v3)
    with pytest.raises(Exception, match="pinned"):                # not the server it expects
        _talk(server, {"server_public_keys": ["ab" * 32], "min_protocol": "4.0"}, api_key=api_key, jwt_secret=jwt_secret)
    with pytest.raises(Exception):                                # the API key still counts
        _talk(server, {"server_public_keys": [pub], "min_protocol": "4.0"}, api_key="wrong-" + api_key,
              jwt_secret=jwt_secret)


def test_v4_client_keys_when_registered(tmp_path):
    pytest.importorskip("smcp_v4")
    import smcp_v4
    ckey = tmp_path / "client.key"
    cpub = smcp_v4.public_hex(smcp_v4.load_or_create_identity(str(ckey)))
    server, _cfg, pub, _key, api_key, jwt_secret = _v4_server(
        tmp_path, extra_security=f'require_client_key = true\n'
                                 f'[security.client_public_keys]\n"agent-7" = ["{cpub}"]')
    result, _ = _talk(server, {"server_public_keys": [pub], "identity_key_path": str(ckey), "min_protocol": "4.0"},
                      api_key=api_key, jwt_secret=jwt_secret)
    assert result == {"principal": "agent-7"}
    with pytest.raises(Exception, match="requires the client to prove"):
        _talk(server, {"server_public_keys": [pub], "min_protocol": "4.0"}, api_key=api_key, jwt_secret=jwt_secret)
