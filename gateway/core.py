"""The gateway: every tool call passes identity -> delegated token -> scope -> Cedar policy -> tool, and is logged."""
import importlib
import json
import sys
import time
from contextlib import AsyncExitStack
from pathlib import Path

from mcp import Client, StdioServerParameters

from . import config
from .audit import Audit
from .identity import AUDIENCE, AuthError, IdP
from .policy import Policy

ROOT = Path(__file__).resolve().parent.parent


class Gateway:
    def __init__(self, isolation: str = "inproc", db_path: str = ":memory:", secret: str | None = None, clock=None):
        self.isolation = isolation
        self.idp = IdP(**({"secret": secret} if secret else {}), **({"clock": clock} if clock else {}))
        self.policy = Policy()
        self.audit = Audit(db_path)
        self._stack: AsyncExitStack | None = None
        self.clients: dict[str, Client] = {}

    # --- lifecycle: one MCP client per tool server ---------------------
    async def start(self):
        self._stack = AsyncExitStack()
        for name, module in config.SERVERS.items():
            if self.isolation == "process":
                # Each tool server runs in its own OS process, talking MCP over stdio.
                target = StdioServerParameters(command=sys.executable, args=["-m", module], cwd=str(ROOT))
            else:
                target = importlib.import_module(module).server
            self.clients[name] = await self._stack.enter_async_context(Client(target))
        return self

    async def stop(self):
        if self._stack:
            await self._stack.aclose()

    async def __aenter__(self):
        return await self.start()

    async def __aexit__(self, *exc):
        await self.stop()

    # --- pass-throughs to the identity provider -------------------------
    def register_agent(self, agent_id: str) -> str:
        return self.idp.register_agent(agent_id)

    def grant(self, user: str, agent: str, scopes: list[str]) -> str:
        return self.idp.grant(user, agent, scopes)

    def revoke(self, grant_id: str) -> None:
        self.idp.revoke(grant_id)

    def exchange(self, agent_credential: str, user: str, scopes: list[str], resource: str | None = None) -> str:
        return self.idp.exchange(agent_credential, user, scopes, resource)

    # --- the decision ----------------------------------------------------
    def authorize(self, agent_credential: str | None, delegated: str, tool: str, args: dict, audience: str = AUDIENCE) -> dict:
        """Pure decision, no tool call. Returns who, what, decision, stage, reason, policies.

        agent_credential=None is bearer mode (the MCP front door): the agent comes from the token.
        """
        d = {"agent": None, "user": None, "scopes": set(), "tool": tool, "args": args, "policies": []}
        try:
            presenting = self.idp.verify_agent(agent_credential) if agent_credential is not None else None
            claims = self.idp.verify_delegated(delegated, presenting, audience)
            d["agent"], d["user"], d["scopes"] = claims["agent"], claims["user"], claims["scopes"]
        except AuthError as e:
            return {**d, "decision": "deny", "stage": e.stage, "reason": e.reason}
        if tool not in config.TOOLS:
            return {**d, "decision": "deny", "stage": "tool", "reason": "unknown tool"}
        needed = config.TOOLS[tool][1]
        if needed not in d["scopes"]:
            return {**d, "decision": "deny", "stage": "scope", "reason": f"user did not grant scope {needed}"}
        ok, pols, why = self.policy.check(d["agent"], d["user"], d["scopes"], tool, args)
        return {**d, "decision": "allow" if ok else "deny", "stage": "policy", "reason": why, "policies": pols}

    async def call_tool(self, agent_credential: str | None, delegated: str, tool: str, args: dict, run_id: str | None = None, audience: str = AUDIENCE) -> dict:
        t0 = time.perf_counter()
        d = self.authorize(agent_credential, delegated, tool, args, audience)
        result = None
        if d["decision"] == "allow":
            server, name = tool.split(".", 1)
            r = await self.clients[server].call_tool(name, args)
            result = "\n".join(getattr(c, "text", "") for c in r.content)
            if r.is_error:
                d.update(decision="error", stage="tool", reason="tool returned an error")
        d["latency_ms"] = (time.perf_counter() - t0) * 1000
        d["audit_id"] = self.audit.record(run_id=run_id, policy_hash=self.policy.hash, result_preview=result, **d)
        d["result"] = result
        d["scopes"] = sorted(d["scopes"])
        return d

    def visible_tools(self, agent_credential: str, delegated: str) -> list[str]:
        """Tools whose scope the user granted. Policy may still refuse a particular call."""
        agent = self.idp.verify_agent(agent_credential)
        scopes = self.idp.verify_delegated(delegated, agent)["scopes"]
        return [t for t, (_, s, _) in config.TOOLS.items() if s in scopes]

    async def tool_schemas(self, names: list[str]) -> list[dict]:
        out = []
        for server in {n.split(".")[0] for n in names}:
            for t in (await self.clients[server].list_tools()).tools:
                full = f"{server}.{t.name}"
                if full in names:
                    out.append({"name": full, "description": t.description or "", "input_schema": t.input_schema})
        return out

    def replay(self, audit_id: int) -> dict:
        """Re-evaluate a logged call against the CURRENT policy. Never re-executes the tool."""
        e = self.audit.get(audit_id)
        if not e:
            raise KeyError(audit_id)
        if e["stage"] in ("identity", "token", "tool") or not e["user"]:
            return {"audit_id": audit_id, "replayable": False, "why": f"denied at {e['stage']} stage; nothing to re-evaluate"}
        args = json.loads(e["args_json"])
        scopes = set(e["scopes"].split())
        needed = config.TOOLS[e["tool"]][1]
        if needed not in scopes:
            ok, pols, why = False, [], f"user did not grant scope {needed}"
        else:
            ok, pols, why = self.policy.check(e["agent"], e["user"], scopes, e["tool"], args)
        now = "allow" if ok else "deny"
        return {"audit_id": audit_id, "replayable": True, "was": e["decision"], "now": now, "changed": now != e["decision"],
                "reason": why, "policies": pols, "policy_hash_then": e["policy_hash"], "policy_hash_now": self.policy.hash}
