"""Mint a token for an MCP host (Claude Code, an IDE, any MCP client) to use against /mcp.

    python -m agents.mint_token approvals-agent dan finance:read finance:write
"""
import os
import sys

import httpx

from agents.admin import admin_headers

BASE = os.getenv("BASE", "http://127.0.0.1:8100")
agent, user, *scopes = sys.argv[1:] or ["approvals-agent", "dan", "finance:read", "finance:write"]
h = httpx.Client(base_url=BASE, headers=admin_headers())
resource = h.get("/.well-known/oauth-protected-resource/mcp").json()["resource"]
cred = h.post(f"/agents/{agent}/register").json()["agent_credential"]
h.post("/grants", json={"user": user, "agent": agent, "scopes": scopes}).raise_for_status()
r = h.post("/oauth/token", data={"grant_type": "urn:ietf:params:oauth:grant-type:token-exchange", "actor_token": cred,
                                 "subject": user, "scope": " ".join(scopes), "resource": resource})
r.raise_for_status()
print(r.json()["access_token"])
