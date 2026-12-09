"""A plain MCP client talking to the gateway's MCP endpoint, the way any MCP host would.

It discovers the authorization server from the endpoint's 401 (RFC 9728), gets a token bound to the
endpoint (RFC 8707 resource + RFC 8693 token exchange), lists tools and calls them. Then it shows the
token checks a generic MCP server doesn't do: wrong audience, revoked grant, company policy.

    make serve        # in one terminal
    make demo-mcp     # in another
"""
import asyncio
import os

import httpx
import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from agents.admin import admin_headers

BASE = os.getenv("BASE", "http://127.0.0.1:8100")
G, R, Y, D, B, X = "\033[32m", "\033[31m", "\033[33m", "\033[2m", "\033[1m", "\033[0m"


def discover(h: httpx.Client, mcp_url: str) -> tuple[str, str]:
    r = h.post(mcp_url, json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
               headers={"accept": "application/json, text/event-stream"})
    challenge = r.headers["www-authenticate"]
    prm_url = challenge.split('resource_metadata="')[1].split('"')[0]
    prm = h.get(prm_url).json()
    asm = h.get(prm["authorization_servers"][0].rstrip("/") + "/.well-known/oauth-authorization-server").json()
    print(f"  {r.status_code} from {mcp_url}\n  {D}WWW-Authenticate: {challenge}{X}")
    print(f"  resource {prm['resource']} → authorization server {asm['issuer']} → token endpoint {asm['token_endpoint']}")
    return prm["resource"], asm["token_endpoint"]


def token(h, token_endpoint, cred, user, scopes, resource):
    r = h.post(token_endpoint, data={"grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
                                     "actor_token": cred, "subject": user, "scope": " ".join(scopes), "resource": resource})
    r.raise_for_status()
    return r.json()["access_token"]


async def call(tok, resource, tool, args, label=""):
    async with httpx2.AsyncClient(headers={"Authorization": f"Bearer {tok}"}) as hc:
        try:
            async with Client(streamable_http_client(resource, http_client=hc)) as c:
                if tool is None:
                    return [t.name for t in (await c.list_tools()).tools]
                r = await c.call_tool(tool, args)
                text = r.content[0].text if r.content else ""
                col, word = (R, "DENY ") if r.is_error else (G, "ALLOW")
                print(f"  {col}{word}{X} {tool} {D}{args}{X}  {label}\n        {D}{text[:110]}{X}")
        except Exception as e:  # the transport refuses before MCP starts: token rejected at the door
            inner = e
            while getattr(inner, "exceptions", None):
                inner = inner.exceptions[0]
            status = getattr(getattr(inner, "response", None), "status_code", None) or str(inner)[:70]
            print(f"  {R}DENY {X} {tool or 'connect'}  {label}\n        {D}refused at the MCP endpoint ({status}){X}")


async def main():
    h = httpx.Client(base_url=BASE, timeout=30)
    A = admin_headers()
    mcp_url = f"{BASE}/mcp"
    print(f"\n{B}1 · Discovery, as the MCP authorization spec describes it{X}")
    resource, token_endpoint = discover(h, mcp_url)

    print(f"\n{B}2 · The agent gets a token for this endpoint, acting for a user{X}")
    cred = h.post("/agents/approvals-agent/register", headers=A).json()["agent_credential"]
    gid = h.post("/grants", headers=A, json={"user": "dan", "agent": "approvals-agent", "scopes": ["finance:read", "finance:write"]}).json()["grant_id"]
    tok = token(h, token_endpoint, cred, "dan", ["finance:read", "finance:write"], resource)
    print(f"  approvals-agent acting for dan · scopes finance:read finance:write · audience {resource}")
    print(f"  tools listed over MCP (only what dan granted): {', '.join(await call(tok, resource, None, None))}")

    print(f"\n{B}3 · Calls over MCP still go through scope, Cedar policy and audit{X}")
    await call(tok, resource, "finance_list_invoices", {"cost_center": "CC-100"}, "own cost center")
    await call(tok, resource, "finance_approve_invoice", {"invoice_id": "INV-1002", "amount": 8800}, "under $10K")
    await call(tok, resource, "finance_approve_invoice", {"invoice_id": "INV-1003", "amount": 52000}, "over the cap")
    await call(tok, resource, "hr_get_salary", {"employee_id": "E2"}, "never granted")

    print(f"\n{B}4 · Token checks at the door{X}")
    other = token(h, token_endpoint, cred, "dan", ["finance:read"], "https://some-other-mcp-server.example/mcp")
    await call(other, resource, "finance_list_invoices", {"cost_center": "CC-100"}, "token minted for a different MCP server")
    h.delete(f"/grants/{gid}", headers=A)
    await call(tok, resource, "finance_list_invoices", {"cost_center": "CC-100"}, "dan revoked the grant; same token")
    print(f"\n{D}Audit view: {BASE}/{X}\n")


if __name__ == "__main__":
    asyncio.run(main())
