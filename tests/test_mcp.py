"""The MCP front door: discovery per the MCP authorization spec, audience binding, policy over MCP, door audit."""
import httpx
import httpx2
import pytest
from fastapi.testclient import TestClient

from gateway import app as appmod
from gateway.identity import AuthError

EXCH = "urn:ietf:params:oauth:grant-type:token-exchange"


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    import os
    os.environ["ISOLATION"] = "inproc"
    os.environ["AUDIT_DB"] = str(tmp_path_factory.mktemp("a") / "audit.db")
    with TestClient(appmod.app, base_url="http://127.0.0.1:8100") as c:
        yield c


def tok(c, agent, user, scopes, resource):
    cred = c.post(f"/agents/{agent}/register").json()["agent_credential"]
    gid = c.post("/grants", json={"user": user, "agent": agent, "scopes": scopes}).json()["grant_id"]
    t = c.post("/oauth/token", data={"grant_type": EXCH, "actor_token": cred, "subject": user, "scope": " ".join(scopes), "resource": resource}).json()["access_token"]
    return t, gid


def test_discovery(client):
    r = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}, headers={"accept": "application/json, text/event-stream"})
    assert r.status_code == 401
    assert 'resource_metadata="http://127.0.0.1:8100/.well-known/oauth-protected-resource/mcp"' in r.headers["www-authenticate"]
    prm = client.get("/.well-known/oauth-protected-resource/mcp").json()
    assert prm["resource"] == "http://127.0.0.1:8100/mcp" and prm["authorization_servers"] == ["http://127.0.0.1:8100"]
    asm = client.get("/.well-known/oauth-authorization-server").json()
    assert asm["issuer"] == "http://127.0.0.1:8100" and EXCH in asm["grant_types_supported"]


def test_audience_binding(client):
    gw = appmod.gw
    good, _ = tok(client, "approvals-agent", "dan", ["finance:read"], "http://127.0.0.1:8100/mcp")
    cred = client.post("/agents/approvals-agent/register").json()["agent_credential"]
    bad = client.post("/oauth/token", data={"grant_type": EXCH, "actor_token": cred, "subject": "dan", "scope": "finance:read",
                                            "resource": "https://elsewhere.example/mcp"}).json()["access_token"]  # same grant, other audience
    assert gw.idp.verify_delegated(good, None, audience="http://127.0.0.1:8100/mcp")["agent"] == "approvals-agent"
    with pytest.raises(AuthError, match="different resource"):
        gw.idp.verify_delegated(bad, None, audience="http://127.0.0.1:8100/mcp")
    r = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                    headers={"accept": "application/json, text/event-stream", "authorization": f"Bearer {bad}"})
    assert r.status_code == 401
    assert gw.audit.query(tool="mcp:connect", decision="deny")


def test_new_grant_replaces_old(client):
    gw = appmod.gw
    old, _ = tok(client, "approvals-agent", "dan", ["finance:read"], "http://127.0.0.1:8100/mcp")
    new, _ = tok(client, "approvals-agent", "dan", ["finance:read", "finance:write"], "http://127.0.0.1:8100/mcp")
    assert gw.idp.verify_delegated(new, None, audience="http://127.0.0.1:8100/mcp")["scopes"] == {"finance:read", "finance:write"}
    with pytest.raises(AuthError, match="revoked"):
        gw.idp.verify_delegated(old, None, audience="http://127.0.0.1:8100/mcp")


def test_tools_and_policy_over_mcp(client):
    t, _ = tok(client, "approvals-agent", "dan", ["finance:read", "finance:write"], "http://127.0.0.1:8100/mcp")
    client.portal.call(_over_mcp, t)  # run on the app's own event loop


async def _over_mcp(t):
    from mcp import Client
    from mcp.client.streamable_http import streamable_http_client
    transport = httpx2.ASGITransport(app=appmod.app)
    async with httpx2.AsyncClient(transport=transport, base_url="http://127.0.0.1:8100", headers={"Authorization": f"Bearer {t}"}) as hc:
        async with Client(streamable_http_client("http://127.0.0.1:8100/mcp", http_client=hc)) as c:
            names = {x.name for x in (await c.list_tools()).tools}
            assert names == {"finance_list_invoices", "finance_approve_invoice"}
            ok = await c.call_tool("finance_approve_invoice", {"invoice_id": "INV-1001", "amount": 1240})
            assert not ok.is_error
            no = await c.call_tool("finance_approve_invoice", {"invoice_id": "INV-1003", "amount": 52000})
            assert no.is_error and "policy" in no.content[0].text
