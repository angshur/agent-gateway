"""The authorization server: how an MCP host gets a token without anyone running a script.

Implements what the MCP authorization spec (2026-07-28) expects of an authorization server:
  - metadata (RFC 8414) at /.well-known/oauth-authorization-server
  - authorization code + PKCE (S256 only), with the `iss` parameter on the response (RFC 9207)
  - the `resource` parameter (RFC 8707): the token's audience is the MCP endpoint, nothing else
  - client registration: dynamic (RFC 7591, public clients only) and pre-registered by an admin
  - refresh tokens, rotated on every use; reusing an old one revokes the whole grant
plus the RFC 8693 token exchange agents use when they hold their own credential.

What is specific to agents: every OAuth client IS an agent. An admin can pre-register a client as a
known agent (e.g. approvals-agent). A client that registers itself becomes a new, unvetted agent,
and company policy gives unvetted agents almost nothing, whatever the user ticks on the consent screen.

Users sign in against a mock directory (config.USERS, password DEMO_PASSWORD). Production signs
users in with the company IdP (OIDC) and never sees a password.
"""
import base64
import hashlib
import hmac
import html
import re
import secrets
import time
from urllib.parse import urlencode, urlparse

import jwt
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel

from . import config
from .identity import AuthError

EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
CODE_TTL = 60
REFRESH_TTL = 24 * 3600
MAX_DYNAMIC_CLIENTS = 200
SCOPES = sorted({s for _, s, _ in config.TOOLS.values()})
SCOPE_TEXT = {
    "hr:directory": "Look up people in the staff directory",
    "hr:sensitive": "Read salaries and other sensitive HR data",
    "finance:read": "See invoices",
    "finance:write": "Approve invoices for payment",
    "code:read": "Read the code repository",
    "code:write": "Open issues in the code repository",
    "ads:write": "Change ad budgets",
}


def _err(error: str, desc: str, status: int = 400) -> JSONResponse:
    return JSONResponse({"error": error, "error_description": desc}, status_code=status, headers={"Cache-Control": "no-store"})


def _loopback(u) -> bool:
    return u.scheme == "http" and u.hostname in ("localhost", "127.0.0.1", "::1")


def redirect_ok(registered: list[str], given: str) -> bool:
    """Exact match, except loopback redirects may use any port (RFC 8252 §7.3): native apps pick a free port."""
    g = urlparse(given)
    for r in registered:
        if r == given:
            return True
        ru = urlparse(r)
        if _loopback(ru) and _loopback(g) and (ru.hostname, ru.path) == (g.hostname, g.path):
            return True
    return False


def valid_redirect(uri: str) -> bool:
    u = urlparse(uri)
    return not u.fragment and (u.scheme == "https" or _loopback(u)) and bool(u.netloc)


class ClientIn(BaseModel):
    agent: str
    redirect_uris: list[str]
    client_name: str | None = None


class VetIn(BaseModel):
    agent: str


PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title}</title><style>
body{{margin:0;background:#F6F7F9;color:#111827;font:15px/1.5 ui-sans-serif,-apple-system,"Segoe UI",sans-serif}}
main{{max-width:460px;margin:48px auto;background:#fff;border:1px solid #E5E7EB;border-radius:12px;padding:28px 30px}}
h1{{font-size:20px;margin:0 0 6px}}p{{color:#4B5563;margin:6px 0 14px}}.who{{font:13px ui-monospace,Menlo,monospace;background:#F3F4F6;padding:8px 10px;border-radius:8px}}
.warn{{background:#FEF3C7;color:#92400E;padding:10px 12px;border-radius:8px;font-size:14px}}.bad{{background:#FEE2E2;color:#991B1B;padding:10px 12px;border-radius:8px}}
label{{display:block;margin:8px 0}}input[type=text],input[type=password]{{width:100%;box-sizing:border-box;padding:9px 10px;border:1px solid #D1D5DB;border-radius:8px;font:inherit}}
.scope{{display:flex;gap:10px;align-items:flex-start;padding:8px 0;border-top:1px solid #F3F4F6}}.scope code{{color:#6B7280;font-size:12px}}
.row{{display:flex;gap:10px;margin-top:18px}}button{{font:600 14px inherit;padding:9px 16px;border-radius:8px;border:1px solid #1D4ED8;background:#1D4ED8;color:#fff;cursor:pointer}}
button.no{{background:#fff;color:#374151;border-color:#D1D5DB}}table{{width:100%;border-collapse:collapse;font-size:14px}}td{{padding:8px 4px;border-top:1px solid #F3F4F6;vertical-align:top}}
</style></head><body><main>{body}</main></body></html>"""


def page(title: str, body: str, status: int = 200) -> HTMLResponse:
    return HTMLResponse(PAGE.format(title=html.escape(title), body=body), status_code=status,
                        headers={"Cache-Control": "no-store", "X-Frame-Options": "DENY", "Content-Security-Policy": "frame-ancestors 'none'"})


class OAuth:
    def __init__(self, get_gateway, base: str, require_admin):
        self.gw, self.base, self.resource = get_gateway, base, base + "/mcp"
        self.clients: dict[str, dict] = {}
        self.codes: dict[str, dict] = {}
        self.refresh: dict[str, dict] = {}
        self.used_refresh: dict[str, str] = {}  # old refresh token -> grant id, for reuse detection
        self.router = r = APIRouter()
        r.get("/.well-known/oauth-authorization-server")(self.metadata)
        r.post("/register", status_code=201)(self.register)
        r.get("/authorize")(self.authorize_page)
        r.post("/authorize")(self.authorize_submit)
        r.post("/oauth/token")(self.token)
        r.get("/account")(self.account)
        r.post("/account")(self.account_login)
        r.post("/account/revoke")(self.account_revoke)
        r.post("/admin/clients", status_code=201, dependencies=[Depends(require_admin)])(self.admin_add_client)
        r.post("/admin/clients/{client_id}/vet", dependencies=[Depends(require_admin)])(self.admin_vet)
        r.get("/admin/clients", dependencies=[Depends(require_admin)])(self.admin_list)

    # ---- metadata --------------------------------------------------------------------------------
    def metadata(self):
        return {"issuer": self.base, "authorization_endpoint": f"{self.base}/authorize", "token_endpoint": f"{self.base}/oauth/token",
                "registration_endpoint": f"{self.base}/register", "response_types_supported": ["code"],
                "grant_types_supported": ["authorization_code", "refresh_token", EXCHANGE],
                "code_challenge_methods_supported": ["S256"], "token_endpoint_auth_methods_supported": ["none"],
                "scopes_supported": SCOPES, "authorization_response_iss_parameter_supported": True,
                "client_id_metadata_document_supported": False}

    # ---- clients ---------------------------------------------------------------------------------
    def _bind_agent(self, client: dict, agent: str, groups: list[str]) -> None:
        g = self.gw()
        client["agent"] = agent
        g.idp.agents.add(agent)
        g.policy.add_agent(agent, groups)

    async def register(self, request: Request):
        """Dynamic client registration (RFC 7591). Public clients only; the app becomes an unvetted agent."""
        try:
            m = await request.json()
        except Exception:
            return _err("invalid_client_metadata", "body must be JSON")
        uris = m.get("redirect_uris") or []
        if not uris or not all(isinstance(u, str) and valid_redirect(u) for u in uris):
            return _err("invalid_redirect_uri", "redirect_uris must be https, or http on localhost/127.0.0.1")
        if m.get("token_endpoint_auth_method", "none") != "none":
            return _err("invalid_client_metadata", "only public clients (token_endpoint_auth_method=none) are supported")
        if sum(1 for c in self.clients.values() if not c["vetted"]) >= MAX_DYNAMIC_CLIENTS:
            return _err("invalid_client_metadata", "registration limit reached", 429)
        name = str(m.get("client_name") or "unnamed app")[:60]
        cid = "dyn_" + secrets.token_urlsafe(12)
        slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:24] or "app"
        client = {"client_id": cid, "client_name": name, "redirect_uris": uris, "vetted": False, "created": int(time.time())}
        self._bind_agent(client, f"app-{slug}-{cid[4:8].lower()}", ["unvetted-agents"])
        self.clients[cid] = client
        return JSONResponse({"client_id": cid, "client_id_issued_at": client["created"], "client_name": name, "redirect_uris": uris,
                             "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"],
                             "token_endpoint_auth_method": "none"}, status_code=201)

    def admin_add_client(self, c: ClientIn):
        """Pre-register an app as a known agent (the spec's 'pre-registration' option)."""
        if c.agent not in config.AGENTS:
            raise HTTPException(400, f"unknown agent {c.agent}")
        if not c.redirect_uris or not all(valid_redirect(u) for u in c.redirect_uris):
            raise HTTPException(400, "redirect_uris must be https, or http on localhost")
        cid = "pre_" + secrets.token_urlsafe(12)
        client = {"client_id": cid, "client_name": c.client_name or c.agent, "redirect_uris": c.redirect_uris, "vetted": True, "created": int(time.time())}
        self._bind_agent(client, c.agent, config.AGENTS[c.agent])
        self.clients[cid] = client
        return client

    def admin_vet(self, client_id: str, v: VetIn):
        """An admin vouches for a self-registered app: it now acts as a known agent. Old grants end; users consent again."""
        client = self.clients.get(client_id)
        if not client:
            raise HTTPException(404, "no such client")
        if v.agent not in config.AGENTS:
            raise HTTPException(400, f"unknown agent {v.agent}")
        g = self.gw()
        for gr in g.idp.grants.values():
            if gr.agent == client["agent"]:
                gr.revoked = True
        self._bind_agent(client, v.agent, config.AGENTS[v.agent])
        client["vetted"] = True
        return client

    def admin_list(self):
        return {"clients": list(self.clients.values())}

    # ---- authorize: sign in and consent ----------------------------------------------------------
    def _sign(self, claims: dict, ttl: int) -> str:
        return jwt.encode({**claims, "exp": int(time.time()) + ttl}, self.gw().idp.secret, algorithm="HS256")

    def _unsign(self, tok: str, typ: str) -> dict | None:
        try:
            c = jwt.decode(tok, self.gw().idp.secret, algorithms=["HS256"])
        except jwt.InvalidTokenError:
            return None
        return c if c.get("typ") == typ else None

    def _check_authorize(self, q) -> tuple[dict | None, str | None, str | None]:
        """Returns (client, error to show on the page, error to send back to the app)."""
        client = self.clients.get(q.get("client_id", ""))
        if not client:
            return None, "Unknown app (client_id not registered).", None
        if not redirect_ok(client["redirect_uris"], q.get("redirect_uri", "")):
            return None, "The redirect address doesn't match what this app registered.", None
        if q.get("response_type") != "code":
            return client, None, "unsupported_response_type"
        if q.get("code_challenge_method") != "S256" or not re.fullmatch(r"[A-Za-z0-9_-]{43}", q.get("code_challenge", "")):
            return client, None, "invalid_request"  # PKCE S256 is required
        if q.get("resource") and q["resource"].rstrip("/") != self.resource:
            return client, None, "invalid_target"
        return client, None, None

    def _back(self, redirect_uri: str, **params) -> RedirectResponse:
        params = {k: v for k, v in params.items() if v is not None}
        sep = "&" if "?" in redirect_uri else "?"
        return RedirectResponse(redirect_uri + sep + urlencode({**params, "iss": self.base}), status_code=302)

    def authorize_page(self, request: Request):
        q = dict(request.query_params)
        client, show, send = self._check_authorize(q)
        if show:
            return page("Can't sign in", f'<h1>Can\'t continue</h1><p class="bad">{html.escape(show)}</p>', 400)
        if send:
            return self._back(q["redirect_uri"], error=send, state=q.get("state"))
        requested = set(q.get("scope", "").split())
        ticket = self._sign({"typ": "authz", "q": {k: q.get(k) for k in ("client_id", "redirect_uri", "code_challenge", "state", "resource")}}, 600)
        return page("Sign in", self._consent_html(client, requested, ticket))

    def _consent_html(self, client: dict, requested: set, ticket: str, error: str = "") -> str:
        e = html.escape
        warn = "" if client["vetted"] else (
            '<p class="warn"><b>This app isn\'t vetted by your company.</b> It registered itself, so company policy lets it read code '
            'and nothing else, whatever you tick below. An admin can vet it.</p>')
        scopes = "".join(
            f'<label class="scope"><input type="checkbox" name="scope" value="{s}" {"checked" if s in requested else ""}>'
            f'<span>{e(SCOPE_TEXT.get(s, s))}<br><code>{s}</code></span></label>' for s in SCOPES)
        err = f'<p class="bad">{e(error)}</p>' if error else ""
        return (f'<h1>Sign in to allow an agent</h1><p><b>{e(client["client_name"])}</b> wants to act for you as agent</p>'
                f'<div class="who">{e(client["agent"])}</div>{warn}{err}'
                f'<form method="post" action="/authorize"><input type="hidden" name="ticket" value="{e(ticket)}">'
                '<label>Username<input type="text" name="username" autocomplete="username" required></label>'
                '<label>Password<input type="password" name="password" autocomplete="current-password" required></label>'
                f'<p style="margin-top:18px"><b>What it may do</b> (you can untick anything)</p>{scopes}'
                '<p style="font-size:13px">Your company\'s policy still applies to every call, and you can revoke this any time at '
                '<a href="/account">/account</a>.</p>'
                '<div class="row"><button name="decision" value="allow">Allow</button>'
                '<button class="no" name="decision" value="deny">Deny</button></div></form>')

    @staticmethod
    def check_password(user: str, password: str) -> bool:
        return user in config.USERS and hmac.compare_digest(password.encode(), config.DEMO_PASSWORD.encode())

    async def authorize_submit(self, request: Request):
        f = await request.form()
        t = self._unsign(str(f.get("ticket", "")), "authz")
        if not t:
            return page("Expired", '<h1>This sign-in page expired</h1><p>Go back to the app and start again.</p>', 400)
        q = t["q"]
        client = self.clients.get(q["client_id"])
        if not client or not redirect_ok(client["redirect_uris"], q["redirect_uri"]):
            return page("Can't sign in", '<h1>Can\'t continue</h1><p class="bad">Unknown app.</p>', 400)
        if f.get("decision") != "allow":
            return self._back(q["redirect_uri"], error="access_denied", state=q.get("state"))
        user, chosen = str(f.get("username", "")), [s for s in f.getlist("scope") if s in SCOPES]
        if not self.check_password(user, str(f.get("password", ""))):
            return page("Sign in", self._consent_html(client, set(chosen), f["ticket"], "Wrong username or password."), 401)
        if not chosen:
            return page("Sign in", self._consent_html(client, set(), f["ticket"], "Tick at least one thing the agent may do."), 400)
        grant_id = self.gw().idp.grant(user, client["agent"], chosen)
        code = secrets.token_urlsafe(32)
        self.codes[code] = {"client_id": client["client_id"], "redirect_uri": q["redirect_uri"], "challenge": q["code_challenge"],
                            "user": user, "agent": client["agent"], "scopes": chosen, "grant_id": grant_id,
                            "resource": (q.get("resource") or self.resource).rstrip("/"), "exp": time.time() + CODE_TTL}
        return self._back(q["redirect_uri"], code=code, state=q.get("state"))

    # ---- token endpoint --------------------------------------------------------------------------
    def _issue(self, client_id: str, user: str, agent: str, scopes: list[str], grant_id: str, resource: str) -> dict:
        access = self.gw().idp.mint(user, agent, scopes, grant_id, resource)
        rt = secrets.token_urlsafe(32)
        self.refresh[rt] = {"client_id": client_id, "user": user, "agent": agent, "scopes": scopes, "grant_id": grant_id,
                            "resource": resource, "exp": time.time() + REFRESH_TTL}
        return {"access_token": access, "token_type": "Bearer", "expires_in": 900, "refresh_token": rt, "scope": " ".join(sorted(scopes))}

    async def token(self, request: Request):
        f = await request.form()
        gt = f.get("grant_type")
        idp = self.gw().idp
        if gt == "authorization_code":
            c = self.codes.pop(str(f.get("code", "")), None)  # single use: popped even if the checks below fail
            if not c or c["exp"] < time.time():
                return _err("invalid_grant", "code is invalid, expired or already used")
            if f.get("client_id") != c["client_id"] or f.get("redirect_uri") != c["redirect_uri"]:
                return _err("invalid_grant", "client_id or redirect_uri doesn't match the authorization request")
            verifier = str(f.get("code_verifier", ""))
            digest = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
            if not hmac.compare_digest(digest, c["challenge"]):
                return _err("invalid_grant", "PKCE verification failed")
            if f.get("resource") and str(f["resource"]).rstrip("/") != c["resource"]:
                return _err("invalid_target", "resource doesn't match the authorization request")
            try:
                idp._active_grant(c["grant_id"])
            except AuthError as e:
                return _err("invalid_grant", e.reason)
            return JSONResponse(self._issue(c["client_id"], c["user"], c["agent"], c["scopes"], c["grant_id"], c["resource"]),
                                headers={"Cache-Control": "no-store"})
        if gt == "refresh_token":
            old = str(f.get("refresh_token", ""))
            if old in self.used_refresh:  # replay of a rotated token: assume theft, end the grant (OAuth 2.1 §4.3.1)
                idp.grants[self.used_refresh[old]].revoked = True
                return _err("invalid_grant", "refresh token reused; the grant has been revoked")
            r = self.refresh.pop(old, None)
            if not r or r["exp"] < time.time() or f.get("client_id") != r["client_id"]:
                return _err("invalid_grant", "refresh token is invalid or expired")
            self.used_refresh[old] = r["grant_id"]
            try:
                idp._active_grant(r["grant_id"])
            except AuthError as e:
                return _err("invalid_grant", e.reason)
            scopes = r["scopes"]
            if f.get("scope"):
                asked = set(str(f["scope"]).split())
                if not asked <= set(scopes):
                    return _err("invalid_scope", "can't widen scope on refresh")
                scopes = sorted(asked)
            return JSONResponse(self._issue(r["client_id"], r["user"], r["agent"], scopes, r["grant_id"], r["resource"]),
                                headers={"Cache-Control": "no-store"})
        if gt == EXCHANGE:
            try:
                tok = idp.exchange(str(f.get("actor_token", "")), str(f.get("subject", "")), str(f.get("scope", "")).split(),
                                   f.get("resource"))
            except AuthError as e:
                return _err("invalid_grant", e.reason)
            return JSONResponse({"access_token": tok, "issued_token_type": "urn:ietf:params:oauth:token-type:jwt",
                                 "token_type": "Bearer", "expires_in": 900}, headers={"Cache-Control": "no-store"})
        return _err("unsupported_grant_type", f"grant_type {gt!r} is not supported")

    # ---- account: see and revoke grants ----------------------------------------------------------
    def _login_form(self, error: str = "") -> str:
        err = f'<p class="bad">{html.escape(error)}</p>' if error else ""
        return ('<h1>Your agents</h1><p>Sign in to see which agents can act for you, and revoke any of them.</p>' + err +
                '<form method="post" action="/account"><label>Username<input type="text" name="username" required></label>'
                '<label>Password<input type="password" name="password" required></label><div class="row"><button>Sign in</button></div></form>')

    def account(self, request: Request):
        s = self._unsign(request.cookies.get("gw_session", ""), "session")
        return page("Your agents", self._grants_html(s["sub"]) if s else self._login_form())

    async def account_login(self, request: Request):
        f = await request.form()
        user = str(f.get("username", ""))
        if not self.check_password(user, str(f.get("password", ""))):
            return page("Your agents", self._login_form("Wrong username or password."), 401)
        resp = RedirectResponse("/account", status_code=303)
        resp.set_cookie("gw_session", self._sign({"typ": "session", "sub": user}, 1800), httponly=True, samesite="strict",
                        secure=self.base.startswith("https"))
        return resp

    async def account_revoke(self, request: Request):
        s = self._unsign(request.cookies.get("gw_session", ""), "session")
        if not s:
            return RedirectResponse("/account", status_code=303)
        f = await request.form()
        g = self.gw().idp.grants.get(str(f.get("grant_id", "")))
        if g and g.user == s["sub"]:
            g.revoked = True
        return RedirectResponse("/account", status_code=303)

    def _grants_html(self, user: str) -> str:
        e = html.escape
        names = {c["agent"]: c["client_name"] for c in self.clients.values()}
        live = [g for g in self.gw().idp.grants.values() if g.user == user and not g.revoked and g.expires_at > time.time()]
        rows = "".join(
            f'<tr><td><b>{e(names.get(g.agent, g.agent))}</b><br><code>{e(g.agent)}</code></td><td><code>{e(" ".join(sorted(g.scopes)))}</code></td>'
            f'<td><form method="post" action="/account/revoke"><input type="hidden" name="grant_id" value="{e(g.id)}">'
            '<button class="no">Revoke</button></form></td></tr>' for g in live)
        return (f'<h1>Agents acting for {e(user)}</h1><p>Revoking stops the agent on its very next call.</p>'
                + (f'<table>{rows}</table>' if rows else '<p>No agent can act for you right now.</p>'))
