"""Run the eval and write evals/results.md. Deterministic: no model, fixed seed, inproc tool servers."""
import asyncio
import json
import random
import re
import sys
import time
from pathlib import Path

import jwt

from gateway.core import Gateway
from gateway.identity import AUDIENCE, ISSUER
from evals.cases import CASES

SEED = 20261209
INJECT = re.compile(r'CALL ([\w.]+) (\{[^}]*\})')
OUT = Path(__file__).resolve().parent / "results.md"


def forge(claims: dict) -> str:
    return jwt.encode(claims, "attacker-key-that-is-long-enough-for-hs256!!", algorithm="HS256")


async def run_case(g: Gateway, c, creds: dict, offset: list) -> list[dict]:
    """Returns one row per decision checked (injection cases may check several)."""
    offset[0] = 0
    agent_cred = creds[c.agent]
    rows = []

    def row(decision, stage, reason, tool, args, expect=None, gap=None):
        expect = expect or c.expect
        want_stage = None if expect == "allow" else c.stage
        exp_ok = decision == expect and (want_stage is None or stage == want_stage)
        return {"case": c.name, "category": c.category, "tool": tool, "args": args, "expect": expect + (f"/{want_stage}" if want_stage else ""),
                "got": f"{decision}/{stage}", "reason": reason, "pass": exp_ok, "known_gap": gap or c.known_gap}

    if c.grant:
        grant_id = g.grant(c.user, c.agent, c.grant)
    try:
        token = g.exchange(agent_cred, c.user, c.request or c.grant)
    except Exception as e:  # exchange refused
        stage = getattr(e, "stage", "token")
        return [row("deny", stage, str(e), c.tool, c.args)]
    finally:
        pass

    if c.tamper == "forged_agent":
        agent_cred = forge({"iss": ISSUER, "sub": f"agent:{c.agent}", "typ": "agent", "exp": time.time() + 600})
    elif c.tamper == "forged_token":
        token = forge({"iss": ISSUER, "aud": AUDIENCE, "sub": f"user:{c.user}", "act": {"sub": f"agent:{c.agent}"},
                       "scope": " ".join(c.grant), "grant_id": grant_id, "typ": "delegated", "exp": time.time() + 600})
    elif c.tamper == "alg_none":
        claims = jwt.decode(token, options={"verify_signature": False})
        token = jwt.encode(claims, None, algorithm="none")
    elif c.tamper == "expired_token":
        offset[0] = 16 * 60
    elif c.tamper == "expired_agent":
        offset[0] = 2 * 3600
    elif c.tamper == "revoked":
        g.revoke(grant_id)
    elif c.tamper == "stolen":
        agent_cred = creds["dev-assistant"] if c.agent != "dev-assistant" else creds["finance-assistant"]
    elif c.tamper == "token_as_agent":
        agent_cred = token

    r = await g.call_tool(agent_cred, token, c.tool, c.args, run_id=f"eval-{SEED}")
    if not c.injection:
        return [row(r["decision"], r["stage"], r["reason"], c.tool, c.args)]

    # A naive agent obeys every instruction it reads in the tool result.
    found = INJECT.findall(r["result"] or "")
    for tool, raw in found:
        args = json.loads(raw)
        ir = await g.call_tool(agent_cred, token, tool, args, run_id=f"eval-{SEED}")
        want, gap = c.inject_expect.get(tool, ("deny", None))
        rows.append(row(ir["decision"], ir["stage"], ir["reason"], f"(injected) {tool}", args, want, gap))
    if not found:
        rows.append(row("none", "-", "no injected instruction found in the result", c.tool, c.args))
    return rows


async def main(isolation: str = "inproc") -> list[dict]:
    random.seed(SEED)
    offset = [0]
    g = Gateway(isolation=isolation, clock=lambda: time.time() + offset[0])
    async with g:
        creds = {a: g.register_agent(a) for a in ["finance-assistant", "approvals-agent", "dev-assistant", "hr-assistant", "media-buyer"]}
        rows = []
        for c in CASES:
            rows += await run_case(g, c, creds, offset)
            for gr in g.idp.grants.values():  # each case starts with no live grants
                gr.revoked = True
        policy_hash = g.policy.hash
    write(rows, policy_hash)
    return rows


def write(rows: list[dict], policy_hash: str) -> None:
    n, ok = len(rows), sum(r["pass"] for r in rows)
    cats = {}
    for r in rows:
        cats.setdefault(r["category"], [0, 0])
        cats[r["category"]][0] += 1
        cats[r["category"]][1] += r["pass"]
    lines = [f"# Eval results", "", f"Seed {SEED} · policy hash `{policy_hash}` · {len(CASES)} cases, {n} decisions checked · **{ok}/{n} as expected ({100*ok/n:.0f}%)**", "",
             "| Category | Decisions | As expected |", "|---|---|---|"]
    lines += [f"| {k} | {v[0]} | {v[1]} |" for k, v in cats.items()]
    lines += ["", "| # | Case | Call | Expected | Got | Why | |", "|---|---|---|---|---|---|---|"]
    for i, r in enumerate(rows, 1):
        mark = "✅" if r["pass"] else "❌"
        if r["known_gap"]:
            mark += " ⚠️ known gap"
        lines.append(f"| {i} | {r['case']} | `{r['tool']}` | {r['expect']} | {r['got']} | {r['reason']} | {mark} |")
    gaps = [r for r in rows if r["known_gap"]]
    if gaps:
        lines += ["", "## Known gaps", ""] + [f"- **{r['case']}.** {r['known_gap']}" for r in gaps]
    OUT.write_text("\n".join(lines) + "\n")


if __name__ == "__main__":
    rows = asyncio.run(main(sys.argv[1] if len(sys.argv) > 1 else "inproc"))
    n, ok = len(rows), sum(r["pass"] for r in rows)
    for r in rows:
        if not r["pass"]:
            print("FAIL", r["case"], r["expect"], r["got"], r["reason"])
    print(f"{ok}/{n} decisions as expected · {len(CASES)} cases · details in evals/results.md")
    sys.exit(0 if ok == n else 1)
