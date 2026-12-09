"""HTTP API and audit view.

Agents send two headers on every call:
  Authorization: Bearer <delegated token>   who they act for, and with what scopes
  X-Agent-Credential: <agent credential>    who they are
"""
import os
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Form, Header, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel

from . import config, mcp_front
from .core import Gateway
from .identity import AuthError

WEB = Path(__file__).resolve().parent.parent / "web"
BASE = os.getenv("PUBLIC_URL", "http://127.0.0.1:8100").rstrip("/")
gw: Gateway | None = None
mcp_server = mcp_front.build(lambda: gw, BASE)
mcp_app = mcp_server.streamable_http_app()


@asynccontextmanager
async def lifespan(app: FastAPI):
    global gw
    Path("data").mkdir(exist_ok=True)
    gw = Gateway(isolation=os.getenv("ISOLATION", "process"), db_path=os.getenv("AUDIT_DB", "data/audit.db"), secret=os.getenv("GATEWAY_SECRET"))
    await gw.start()
    async with mcp_server.session_manager.run():
        yield
    await gw.stop()


app = FastAPI(title="agent-gateway", lifespan=lifespan)


class GrantIn(BaseModel):
    user: str
    agent: str
    scopes: list[str]


class CallIn(BaseModel):
    tool: str
    arguments: dict = {}
    run_id: str | None = None


def _bearer(h: str | None) -> str:
    if not h or not h.startswith("Bearer "):
        raise HTTPException(401, "missing bearer token")
    return h[7:]


@app.post("/agents/{agent_id}/register")
def register(agent_id: str):
    """Demo only. In production the agent's identity comes from workload identity, not an open endpoint."""
    return {"agent_credential": gw.register_agent(agent_id)}


@app.post("/grants")
def grant(g: GrantIn):
    return {"grant_id": gw.grant(g.user, g.agent, g.scopes)}


@app.delete("/grants/{grant_id}")
def revoke(grant_id: str):
    gw.revoke(grant_id)
    return {"revoked": grant_id}


@app.get("/.well-known/oauth-authorization-server")
def as_metadata():
    """RFC 8414 metadata for the mock authorization server. The MCP endpoint's resource metadata points here."""
    return {"issuer": BASE, "token_endpoint": f"{BASE}/oauth/token",
            "grant_types_supported": ["urn:ietf:params:oauth:grant-type:token-exchange"],
            "token_endpoint_auth_methods_supported": ["none"],
            "scopes_supported": sorted({s for _, s, _ in config.TOOLS.values()})}


@app.post("/oauth/token")
def token_exchange(grant_type: str = Form(...), actor_token: str = Form(...), subject: str = Form(...), scope: str = Form(""), resource: str | None = Form(None)):
    """RFC 8693 shape: the agent's credential is the actor token; `subject` names the user it will act for;
    `resource` (RFC 8707) names the MCP server the token is for and becomes its audience."""
    if grant_type != "urn:ietf:params:oauth:grant-type:token-exchange":
        raise HTTPException(400, "unsupported_grant_type")
    try:
        tok = gw.exchange(actor_token, subject, scope.split(), resource)
    except AuthError as e:
        raise HTTPException(403, e.reason)
    return {"access_token": tok, "issued_token_type": "urn:ietf:params:oauth:token-type:jwt", "token_type": "Bearer", "expires_in": 900}


@app.get("/tools")
async def tools(authorization: str | None = Header(None), x_agent_credential: str = Header(...)):
    try:
        names = gw.visible_tools(x_agent_credential, _bearer(authorization))
    except AuthError as e:
        raise HTTPException(403, e.reason)
    return {"tools": await gw.tool_schemas(names)}


@app.post("/tools/call")
async def call(c: CallIn, authorization: str | None = Header(None), x_agent_credential: str = Header(...)):
    return await gw.call_tool(x_agent_credential, _bearer(authorization), c.tool, c.arguments, c.run_id)


@app.get("/audit")
def audit(agent: str | None = None, user: str | None = None, tool: str | None = None, decision: str | None = None, stage: str | None = None, limit: int = 300):
    return {"policy_hash": gw.policy.hash, "entries": gw.audit.query(limit=limit, agent=agent, user=user, tool=tool, decision=decision, stage=stage)}


@app.get("/audit/{entry_id}/replay")
def replay(entry_id: int):
    try:
        return gw.replay(entry_id)
    except KeyError:
        raise HTTPException(404, "no such entry")


@app.get("/")
def ui():
    return FileResponse(WEB / "audit.html")


# The MCP endpoint (/mcp) and its protected-resource metadata (/.well-known/oauth-protected-resource/mcp).
# Mounted last so the routes above take precedence.
app.mount("/", mcp_app)
