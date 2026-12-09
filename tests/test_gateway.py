import asyncio
import shutil
from pathlib import Path

from evals.run import main as run_eval
from gateway.core import Gateway
from gateway.policy import POLICY_DIR, Policy


def test_eval_all_as_expected():
    rows = asyncio.run(run_eval("inproc"))
    failed = [r for r in rows if not r["pass"]]
    assert len(rows) >= 40
    assert not failed, failed


def test_tool_servers_run_in_separate_processes():
    async def go():
        async with Gateway(isolation="process") as g:
            cred = g.register_agent("dev-assistant")
            g.grant("bob", "dev-assistant", ["code:read"])
            tok = g.exchange(cred, "bob", ["code:read"])
            return await g.call_tool(cred, tok, "code.read_file", {"path": "README.md"})
    r = asyncio.run(go())
    assert r["decision"] == "allow" and "payments-service" in r["result"]


def test_replay_shows_what_a_policy_change_would_do(tmp_path: Path):
    async def go():
        async with Gateway() as g:
            cred = g.register_agent("approvals-agent")
            g.grant("dan", "approvals-agent", ["finance:write"])
            tok = g.exchange(cred, "dan", ["finance:write"])
            r = await g.call_tool(cred, tok, "finance.approve_invoice", {"invoice_id": "INV-1002", "amount": 8800})
            assert r["decision"] == "allow"
            for f in POLICY_DIR.glob("*.cedar"):
                shutil.copy(f, tmp_path / f.name)
            p = tmp_path / "enterprise.cedar"
            p.write_text(p.read_text().replace("context.args.amount < 10000", "context.args.amount < 5000"))
            g.policy = Policy(tmp_path)
            return g.replay(r["audit_id"])
    rep = asyncio.run(go())
    assert rep["changed"] and rep["was"] == "allow" and rep["now"] == "deny"


def test_every_call_is_audited():
    async def go():
        async with Gateway() as g:
            cred = g.register_agent("finance-assistant")
            g.grant("alice", "finance-assistant", ["finance:read"])
            tok = g.exchange(cred, "alice", ["finance:read"])
            await g.call_tool(cred, tok, "finance.list_invoices", {"cost_center": "CC-100"})
            await g.call_tool(cred, tok, "finance.list_invoices", {"cost_center": "CC-200"})
            await g.call_tool(cred, "garbage", "finance.list_invoices", {"cost_center": "CC-100"})
            return g.audit.query()
    log = asyncio.run(go())
    assert [e["decision"] for e in log] == ["deny", "deny", "allow"]
    assert all(e["args_hash"] and e["stage"] for e in log)
