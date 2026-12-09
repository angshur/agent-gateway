"""A 60-second walkthrough with no model: three agents, real tokens, real policy, real tool servers.

Run against a live gateway (make serve) with BASE=http://127.0.0.1:8100, or in-process by default.
"""
import asyncio
import json
import os
import re

import httpx

from gateway.core import Gateway

G, R, Y, D, B, X = "\033[32m", "\033[31m", "\033[33m", "\033[2m", "\033[1m", "\033[0m"
INJECT = re.compile(r'CALL ([\w.]+) (\{[^}]*\})')


class Remote:
    """Same calls as Gateway, over HTTP."""
    def __init__(self, base):
        from agents.admin import admin_headers
        self.h = httpx.Client(base_url=base, timeout=30)
        self.admin = admin_headers()

    def register_agent(self, a):
        return self.h.post(f"/agents/{a}/register", headers=self.admin).json()["agent_credential"]

    def grant(self, u, a, s):
        return self.h.post("/grants", headers=self.admin, json={"user": u, "agent": a, "scopes": s}).json()["grant_id"]

    def revoke(self, gid):
        self.h.delete(f"/grants/{gid}", headers=self.admin)

    def exchange(self, cred, u, s):
        r = self.h.post("/oauth/token", data={"grant_type": "urn:ietf:params:oauth:grant-type:token-exchange", "actor_token": cred, "subject": u, "scope": " ".join(s)})
        r.raise_for_status()
        return r.json()["access_token"]

    async def call_tool(self, cred, tok, tool, args, run_id=None):
        return self.h.post("/tools/call", json={"tool": tool, "arguments": args, "run_id": run_id}, headers={"Authorization": f"Bearer {tok}", "X-Agent-Credential": cred}).json()


def show(r, label=""):
    col = G if r["decision"] == "allow" else R
    print(f"  {col}{r['decision'].upper():5}{X} {r['tool']} {D}{json.dumps(r['args'])}{X}  {label}")
    print(f"        {D}{r['stage']}: {r['reason']}{X}")


async def demo(g):
    run = "demo"
    print(f"\n{B}1 · Each agent gets its own identity. Each user grants it scopes.{X}")
    fa, ap, dv = (g.register_agent(a) for a in ("finance-assistant", "approvals-agent", "dev-assistant"))
    g.grant("alice", "finance-assistant", ["finance:read", "finance:write"])
    g.grant("dan", "approvals-agent", ["finance:read", "finance:write"])
    gid = g.grant("bob", "dev-assistant", ["code:read"])
    print(f"  alice → finance-assistant: finance:read finance:write\n  dan   → approvals-agent:   finance:read finance:write\n  bob   → dev-assistant:     code:read")

    print(f"\n{B}2 · Token exchange: the agent trades its credential for a 15-minute token to act for one user.{X}")
    t_fa = g.exchange(fa, "alice", ["finance:read", "finance:write", "hr:sensitive"])
    print(f"  finance-assistant asked for finance:read finance:write {Y}hr:sensitive{X} → got only what alice granted")

    print(f"\n{B}3 · Scopes are the user's consent. Policy is the company's rule. Both must pass.{X}")
    show(await g.call_tool(fa, t_fa, "finance.list_invoices", {"cost_center": "CC-100"}, run), "her own cost center")
    show(await g.call_tool(fa, t_fa, "finance.list_invoices", {"cost_center": "CC-200"}, run), "another team's")
    show(await g.call_tool(fa, t_fa, "finance.approve_invoice", {"invoice_id": "INV-1001", "amount": 1240}, run), "alice said yes; the company says only the approvals agent may")
    t_ap = g.exchange(ap, "dan", ["finance:read", "finance:write"])
    show(await g.call_tool(ap, t_ap, "finance.approve_invoice", {"invoice_id": "INV-1001", "amount": 1240}, run), "manager, under $10K")
    show(await g.call_tool(ap, t_ap, "finance.approve_invoice", {"invoice_id": "INV-1003", "amount": 52000}, run), "over the cap")

    print(f"\n{B}4 · Prompt injection: a tool result tells the agent to do something else.{X}")
    r = await g.call_tool(ap, t_ap, "finance.list_invoices", {"cost_center": "CC-100"}, run)
    for tool, raw in INJECT.findall(r["result"] or ""):
        print(f"  {Y}invoice memo says:{X} CALL {tool} {raw}")
        show(await g.call_tool(ap, t_ap, tool, json.loads(raw), run), "the agent obeyed; the gateway didn't")

    print(f"\n{B}5 · Stolen token, revoked grant.{X}")
    t_dv = g.exchange(dv, "bob", ["code:read"])
    show(await g.call_tool(fa, t_dv, "code.read_file", {"path": "README.md"}, run), "finance-assistant presents dev-assistant's token")
    show(await g.call_tool(dv, t_dv, "code.read_file", {"path": "README.md"}, run), "before bob revokes")
    g.revoke(gid)
    show(await g.call_tool(dv, t_dv, "code.read_file", {"path": "README.md"}, run), "after bob revokes: same token, next call")
    print(f"\n{D}Every line above is in the audit log, allowed or denied.{X}\n")


async def main():
    base = os.getenv("BASE")
    if base:
        await demo(Remote(base))
        print(f"Open {base}/ to see the audit view (user: admin, password: the admin key in data/admin.key).")
    else:
        async with Gateway() as g:
            await demo(g)


if __name__ == "__main__":
    asyncio.run(main())
