"""Sign-in for MCP hosts: the official MCP SDK client runs the whole flow (discovery, dynamic registration,
PKCE, consent, token, refresh) against the gateway; then the attacks the flow must stop."""
import base64
import hashlib
import secrets
from urllib.parse import parse_qs, urlparse

import httpx2
import pytest

from gateway import app as appmod
from tests.conftest import ADMIN

BASE = "http://127.0.0.1:8100"
MCP = BASE + "/mcp"
REDIRECT = "http://localhost:33418/callback"




def pkce():
    v = secrets.token_urlsafe(48)
    return v, base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode()


def register(c, name="Some Desktop App"):
    r = c.post("/register", json={"client_name": name, "redirect_uris": [REDIRECT], "token_endpoint_auth_method": "none"})
    assert r.status_code == 201
    return r.json()["client_id"]


def sign_in(c, client_id, user, scopes, challenge, password="demo", redirect=REDIRECT, decision="allow"):
    r = c.get("/authorize", params={"response_type": "code", "client_id": client_id, "redirect_uri": redirect, "code_challenge": challenge,
                                    "code_challenge_method": "S256", "state": "xyz", "resource": MCP, "scope": " ".join(scopes)})
    assert r.status_code == 200, r.text
    ticket = r.text.split('name="ticket" value="')[1].split('"')[0]
    return c.post("/authorize", data={"ticket": ticket, "username": user, "password": password, "scope": scopes, "decision": decision})


def code_from(r):
    assert r.status_code == 302, r.text
    q = parse_qs(urlparse(r.headers["location"]).query)
    assert q["iss"] == [BASE] and q["state"] == ["xyz"]
    return q["code"][0]


def token(c, **form):
    return c.post("/oauth/token", data=form)


# --- admin -----------------------------------------------------------------------------------------
def test_admin_endpoints_need_the_key(client):
    for method, path in [("post", "/agents/approvals-agent/register"), ("post", "/grants"), ("get", "/audit"), ("get", "/"), ("get", "/admin/clients")]:
        assert getattr(client, method)(path).status_code == 401, path
    assert client.get("/audit", headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert client.get("/audit", headers=ADMIN).status_code == 200
    basic = base64.b64encode(b"admin:" + ADMIN["Authorization"][7:].encode()).decode()
    assert client.get("/audit", headers={"Authorization": f"Basic {basic}"}).status_code == 200


def test_metadata(client):
    m = client.get("/.well-known/oauth-authorization-server").json()
    assert m["issuer"] == BASE and m["code_challenge_methods_supported"] == ["S256"]
    assert {"authorization_code", "refresh_token"} <= set(m["grant_types_supported"]) and m["registration_endpoint"] == BASE + "/register"


# --- the official SDK client does the whole flow ---------------------------------------------------
def test_sdk_client_full_flow(client):
    client.portal.call(_sdk_flow)


async def _sdk_flow():
    from mcp import Client
    from mcp.client.auth import OAuthClientProvider
    from mcp.client.streamable_http import streamable_http_client
    from mcp.shared.auth import AuthorizationCodeResult, OAuthClientMetadata

    class Mem:
        tokens = info = None
        async def get_tokens(self): return self.tokens
        async def set_tokens(self, t): self.tokens = t
        async def get_client_info(self): return self.info
        async def set_client_info(self, i): self.info = i

    transport = httpx2.ASGITransport(app=appmod.app)
    landed = {}

    async def redirect_handler(url: str):  # plays the user in the browser: sign in as bob, tick code:read and finance:read
        async with httpx2.AsyncClient(transport=transport, base_url=BASE) as b:
            page = await b.get(url)
            assert page.status_code == 200 and "isn't vetted" in page.text
            ticket = page.text.split('name="ticket" value="')[1].split('"')[0]
            r = await b.post("/authorize", data={"ticket": ticket, "username": "bob", "password": "demo",
                                                 "scope": ["code:read", "finance:read"], "decision": "allow"})
            landed.update({k: v[0] for k, v in parse_qs(urlparse(r.headers["location"]).query).items()})

    async def callback_handler():
        return AuthorizationCodeResult(code=landed["code"], state=landed.get("state"), iss=landed.get("iss"))

    storage = Mem()
    provider = OAuthClientProvider(
        server_url=MCP, storage=storage, redirect_handler=redirect_handler, callback_handler=callback_handler,
        client_metadata=OAuthClientMetadata(client_name="Test Host", redirect_uris=[REDIRECT], grant_types=["authorization_code", "refresh_token"],
                                            response_types=["code"], token_endpoint_auth_method="none"))
    async with httpx2.AsyncClient(transport=transport, base_url=BASE, auth=provider) as hc:
        async with Client(streamable_http_client(MCP, http_client=hc)) as c:
            names = {t.name for t in (await c.list_tools()).tools}
            assert names == {"code_read_file", "code_search", "finance_list_invoices"}  # only what bob ticked
            ok = await c.call_tool("code_read_file", {"path": "README.md"})
            assert not ok.is_error
            # bob ticked finance:read, but this app is unvetted: company policy says no
            no = await c.call_tool("finance_list_invoices", {"cost_center": "CC-200"})
            assert no.is_error and "policy" in no.content[0].text
    assert storage.info.client_id.startswith("dyn_") and storage.tokens.refresh_token


# --- the attacks -----------------------------------------------------------------------------------
def test_pkce_code_reuse_and_redirect(client):
    cid = register(client)
    v, ch = pkce()
    code = code_from(sign_in(client, cid, "bob", ["code:read"], ch))
    base = {"grant_type": "authorization_code", "client_id": cid, "redirect_uri": REDIRECT, "resource": MCP}
    assert token(client, **base, code=code, code_verifier="x" * 50).json()["error"] == "invalid_grant"  # wrong verifier
    assert token(client, **base, code=code, code_verifier=v).json()["error"] == "invalid_grant"  # the code burned on first use
    code = code_from(sign_in(client, cid, "bob", ["code:read"], ch))
    assert token(client, **{**base, "redirect_uri": "http://localhost:9/evil"}, code=code, code_verifier=v).json()["error"] == "invalid_grant"
    r = client.get("/authorize", params={"response_type": "code", "client_id": cid, "redirect_uri": "https://evil.example/cb",
                                         "code_challenge": ch, "code_challenge_method": "S256"})
    assert r.status_code == 400  # never redirects to an unregistered address
    r = client.get("/authorize", params={"response_type": "code", "client_id": cid, "redirect_uri": REDIRECT, "state": "xyz"})
    assert "error=invalid_request" in r.headers["location"]  # no PKCE, no code


def test_wrong_password_and_deny(client):
    cid = register(client)
    _, ch = pkce()
    assert sign_in(client, cid, "bob", ["code:read"], ch, password="nope").status_code == 401
    r = sign_in(client, cid, "bob", ["code:read"], ch, decision="deny")
    assert "error=access_denied" in r.headers["location"]


def test_refresh_rotation_reuse_and_revoke(client):
    cid = register(client)
    v, ch = pkce()
    code = code_from(sign_in(client, cid, "bob", ["code:read"], ch))
    t1 = token(client, grant_type="authorization_code", client_id=cid, redirect_uri=REDIRECT, code=code, code_verifier=v, resource=MCP).json()
    t2 = token(client, grant_type="refresh_token", client_id=cid, refresh_token=t1["refresh_token"]).json()
    assert t2["refresh_token"] != t1["refresh_token"]
    assert token(client, grant_type="refresh_token", client_id=cid, refresh_token=t2["refresh_token"], scope="code:read code:write").json()["error"] == "invalid_scope"
    # replaying the first (rotated) refresh token looks like theft: the grant ends
    assert "reused" in token(client, grant_type="refresh_token", client_id=cid, refresh_token=t1["refresh_token"]).json()["error_description"]
    hdr = {"accept": "application/json, text/event-stream", "authorization": f"Bearer {t2['access_token']}"}
    assert client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}, headers=hdr).status_code == 401


def test_account_page_revokes(client):
    cid = register(client, "Revoke Me")
    v, ch = pkce()
    code = code_from(sign_in(client, cid, "carol", ["code:read"], ch))
    t = token(client, grant_type="authorization_code", client_id=cid, redirect_uri=REDIRECT, code=code, code_verifier=v, resource=MCP).json()
    client.post("/account", data={"username": "carol", "password": "demo"})
    page = client.get("/account").text
    assert "Revoke Me" in page
    gid = page.split('name="grant_id" value="')[1].split('"')[0]
    client.post("/account/revoke", data={"grant_id": gid})
    assert "Revoke Me" not in client.get("/account").text
    assert token(client, grant_type="refresh_token", client_id=cid, refresh_token=t["refresh_token"]).json()["error"] == "invalid_grant"


def test_vetting_promotes_an_app(client):
    cid = register(client, "Approvals App")
    r = client.post(f"/admin/clients/{cid}/vet", json={"agent": "approvals-agent"}, headers=ADMIN)
    assert r.status_code == 200 and r.json()["agent"] == "approvals-agent"
    v, ch = pkce()
    page = client.get("/authorize", params={"response_type": "code", "client_id": cid, "redirect_uri": REDIRECT, "code_challenge": ch,
                                            "code_challenge_method": "S256", "state": "xyz"}).text
    assert "isn't vetted" not in page
    code = code_from(sign_in(client, cid, "dan", ["finance:read", "finance:write"], ch))
    t = token(client, grant_type="authorization_code", client_id=cid, redirect_uri=REDIRECT, code=code, code_verifier=v, resource=MCP).json()
    claims = appmod.gw.idp.verify_delegated(t["access_token"], None, audience=MCP)
    assert claims["agent"] == "approvals-agent" and claims["user"] == "dan"


def test_dynamic_registration_rejects_bad_redirects(client):
    for bad in (["http://evil.example/cb"], ["javascript:alert(1)"], [], ["https://ok.example/cb#frag"]):
        assert client.post("/register", json={"client_name": "x", "redirect_uris": bad}).status_code == 400
    assert client.post("/register", json={"redirect_uris": [REDIRECT], "token_endpoint_auth_method": "client_secret_basic"}).status_code == 400
