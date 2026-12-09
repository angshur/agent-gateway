"""Mock identity provider: agent credentials, user grants, and RFC 8693-style token exchange.

Production replaces this with a real IdP (OAuth 2.1 / OIDC), asymmetric keys from a KMS, and
agent credentials from workload identity (e.g. SPIFFE SVIDs) instead of a registration call.
"""
import secrets
import time
import uuid
from dataclasses import dataclass, field

import jwt

ISSUER = "agent-gateway-idp"
AUDIENCE = "agent-gateway"
DELEGATED_TTL = 15 * 60
AGENT_TTL = 60 * 60


class AuthError(Exception):
    def __init__(self, stage: str, reason: str):
        super().__init__(reason)
        self.stage = stage
        self.reason = reason


@dataclass
class Grant:
    id: str
    user: str
    agent: str
    scopes: frozenset
    expires_at: float
    revoked: bool = False


@dataclass
class IdP:
    secret: str = field(default_factory=lambda: secrets.token_hex(32))
    clock: callable = time.time
    agents: set = field(default_factory=set)
    grants: dict = field(default_factory=dict)

    # --- agent identity -------------------------------------------------
    def register_agent(self, agent_id: str) -> str:
        """Issue the agent its own credential. One per agent; never shared."""
        self.agents.add(agent_id)
        now = self.clock()
        return jwt.encode(
            {"iss": ISSUER, "sub": f"agent:{agent_id}", "typ": "agent", "iat": now, "exp": now + AGENT_TTL, "jti": uuid.uuid4().hex},
            self.secret, algorithm="HS256")

    def verify_agent(self, credential: str) -> str:
        try:
            c = jwt.decode(credential, self.secret, algorithms=["HS256"], options={"require": ["exp", "sub"], "verify_exp": False})
        except jwt.InvalidTokenError:
            raise AuthError("identity", "agent credential invalid or forged")
        if c["exp"] < self.clock():
            raise AuthError("identity", "agent credential expired")
        if c.get("typ") != "agent" or not str(c.get("sub", "")).startswith("agent:"):
            raise AuthError("identity", "not an agent credential")
        agent_id = c["sub"].split(":", 1)[1]
        if agent_id not in self.agents:
            raise AuthError("identity", "agent not registered")
        return agent_id

    # --- user consent ---------------------------------------------------
    def grant(self, user: str, agent: str, scopes: list[str], ttl: int = 24 * 3600) -> str:
        """The user allows this agent to act for them, within these scopes.

        A new grant replaces any live grant for the same user and agent: consent is the user's latest
        decision, and tokens minted under the old grant stop working on their next call.
        """
        for old in self.grants.values():
            if old.user == user and old.agent == agent and not old.revoked:
                old.revoked = True
        g = Grant(id=uuid.uuid4().hex[:12], user=user, agent=agent, scopes=frozenset(scopes), expires_at=self.clock() + ttl)
        self.grants[g.id] = g
        return g.id

    def revoke(self, grant_id: str) -> None:
        self.grants[grant_id].revoked = True

    def _active_grant(self, grant_id: str) -> Grant:
        g = self.grants.get(grant_id)
        if not g:
            raise AuthError("token", "grant not found")
        if g.revoked:
            raise AuthError("token", "grant revoked by the user")
        if g.expires_at < self.clock():
            raise AuthError("token", "grant expired")
        return g

    # --- token exchange (RFC 8693 shape) --------------------------------
    def exchange(self, agent_credential: str, user: str, requested_scopes: list[str], resource: str | None = None) -> str:
        """Agent trades its own credential for a short-lived token to act for `user`.

        sub = the user, act.sub = the agent, scope = granted ∩ requested. Asking for more than the
        user granted silently narrows; asking for nothing the user granted fails. `resource` (RFC 8707)
        becomes the token's audience, so a token minted for one MCP server is refused by any other.
        """
        agent = self.verify_agent(agent_credential)
        g = next((g for g in self.grants.values() if g.user == user and g.agent == agent and not g.revoked and g.expires_at >= self.clock()), None)
        if not g:
            raise AuthError("token", f"{user} has not granted {agent} any access")
        scopes = sorted(set(requested_scopes) & g.scopes)
        if not scopes:
            raise AuthError("token", "none of the requested scopes were granted")
        return self.mint(user, agent, scopes, g.id, resource)

    def mint(self, user: str, agent: str, scopes: list[str], grant_id: str, resource: str | None = None) -> str:
        """Sign a delegated access token. Every path to a token (exchange, authorization code, refresh) ends here."""
        now = self.clock()
        return jwt.encode(
            {"iss": ISSUER, "aud": resource or AUDIENCE, "sub": f"user:{user}", "act": {"sub": f"agent:{agent}"},
             "scope": " ".join(sorted(scopes)), "grant_id": grant_id, "typ": "delegated", "iat": now, "exp": now + DELEGATED_TTL,
             "jti": uuid.uuid4().hex},
            self.secret, algorithm="HS256")

    def verify_delegated(self, token: str, presenting_agent: str | None, audience: str = AUDIENCE) -> dict:
        """Check the delegated token, its audience, that the grant is live, and (when the agent presents
        its own credential) that the token was issued to that agent.

        presenting_agent=None is bearer mode, used by the MCP front door: the agent is read from the
        token's act claim. A stolen bearer token then works for whoever holds it until it expires or the
        grant is revoked; sender-constraining (DPoP, RFC 9449, or mTLS) closes that gap.
        """
        try:
            c = jwt.decode(token, self.secret, algorithms=["HS256"], audience=audience, options={"require": ["exp", "sub", "act"], "verify_exp": False})
        except jwt.InvalidAudienceError:
            raise AuthError("token", "token was issued for a different resource (audience mismatch)")
        except jwt.InvalidTokenError:
            raise AuthError("token", "delegated token invalid or forged")
        if c["exp"] < self.clock():
            raise AuthError("token", "delegated token expired")
        if c.get("typ") != "delegated":
            raise AuthError("token", "not a delegated token")
        actor = str(c["act"].get("sub", "")).split(":", 1)[-1]
        if presenting_agent is not None and actor != presenting_agent:
            raise AuthError("token", "token was issued to a different agent")
        if actor not in self.agents:
            raise AuthError("token", "acting agent not registered")
        self._active_grant(c["grant_id"])  # revocation takes effect on the next call
        return {"user": c["sub"].split(":", 1)[1], "agent": actor, "scopes": set(c["scope"].split()), "grant_id": c["grant_id"],
                "exp": int(c["exp"]), "sender_constrained": presenting_agent is not None}
