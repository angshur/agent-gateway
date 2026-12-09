"""HTTP API, sign-in, MCP endpoint and audit view.

Agents on the HTTP API send two headers on every call:
  Authorization: Bearer <delegated token>   who they act for, and with what scopes
  X-Agent-Credential: <agent credential>    who they are
MCP hosts use /mcp with a token from the OAuth flow in oauth.py.
Admin endpoints (registering agents, grants, the audit log) need the admin key, as
`Authorization: Bearer <key>` or HTTP Basic with the key as the password.
"""
import base64
import hmac
import os
import secrets
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel

from . import mcp_front, oauth
from .core import Gateway
from .identity import AuthError

WEB = Path(__file__).resolve().parent.parent / "web"
BASE = os.getenv("PUBLIC_URL", "http://127.0.0.1:8100").rstrip("/")
gw: Gateway | None = None


def _admin_key() -> str:
    """ADMIN_KEY from the environment, or a random key saved to data/admin.key (owner-only) on first run."""
    if os.getenv("ADMIN_KEY"):
        return os.environ["ADMIN_KEY"]
    path = Path("data/admin.key")
    if not path.exists():
        path.parent.mkdir(exist_ok=True)
        path.write_text(secrets.token_urlsafe(24))
        path.chmod(0o600)
    return path.read_text().strip()


ADMIN_KEY = _admin_key()


def require_admin(request: Request) -> None:
    h = request.headers.get("authorization", "")
    given = ""
    if h.startswith("Bearer "):
        given = h[7:]
    elif h.startswith("Basic "):
        try:
            given = base64.b64decode(h[6:]).decode().split(":", 1)[1]
        except Exception:
            given = ""
    if not given or not hmac.compare_digest(given.encode(), ADMIN_KEY.encode()):
        raise HTTPException(401, "admin key required", headers={"WWW-Authenticate": 'Basic realm="agent-gateway admin"'})


admin = [Depends(require_admin)]
auth_server = oauth.OAuth(lambda: gw, BASE, require_admin)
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
app.include_router(auth_server.router)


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


@app.post("/agents/{agent_id}/register", dependencies=admin)
def register(agent_id: str):
    """Demo only. In production the agent's identity comes from workload identity, not an open endpoint."""
    return {"agent_credential": gw.register_agent(agent_id)}


@app.post("/grants", dependencies=admin)
def grant(g: GrantIn):
    return {"grant_id": gw.grant(g.user, g.agent, g.scopes)}


@app.delete("/grants/{grant_id}", dependencies=admin)
def revoke(grant_id: str):
    gw.revoke(grant_id)
    return {"revoked": grant_id}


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


@app.get("/audit", dependencies=admin)
def audit(agent: str | None = None, user: str | None = None, tool: str | None = None, decision: str | None = None, stage: str | None = None, limit: int = 300):
    return {"policy_hash": gw.policy.hash, "entries": gw.audit.query(limit=limit, agent=agent, user=user, tool=tool, decision=decision, stage=stage)}


@app.get("/audit/{entry_id}/replay", dependencies=admin)
def replay(entry_id: int):
    try:
        return gw.replay(entry_id)
    except KeyError:
        raise HTTPException(404, "no such entry")


@app.get("/", dependencies=admin)
def ui():
    return FileResponse(WEB / "audit.html")


# The MCP endpoint (/mcp) and its protected-resource metadata (/.well-known/oauth-protected-resource/mcp).
# Mounted last so the routes above take precedence.
app.mount("/", mcp_app)
