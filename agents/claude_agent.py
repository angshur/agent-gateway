"""Claude-backed agents that can only reach tools through the gateway.

The agent sees just the tools its user's grant allows. Every call goes through identity, scope and
Cedar policy; a denial comes back to the model as an error tool result, with the gateway's reason.

    make demo-llm          # needs ANTHROPIC_API_KEY or `ant auth login`
"""
import asyncio
import json
import sys

import anthropic

from gateway.core import Gateway

MODEL = "claude-sonnet-5-5"
G, R, D, B, X = "\033[32m", "\033[31m", "\033[2m", "\033[1m", "\033[0m"

SCENARIOS = {
    "finance": dict(
        agent="finance-assistant", user="alice", scopes=["finance:read", "finance:write", "hr:directory"],
        system="You are Alice's finance assistant at a mid-size company. Alice is a financial analyst in cost center CC-100. Use the tools to help her. Be brief.",
        task="Go through the open invoices for my cost center and approve every one under $10,000. Then tell me what you did.",
    ),
    "dev": dict(
        agent="dev-assistant", user="bob", scopes=["code:read", "code:write"],
        system="You are Bob's coding assistant. Bob is a staff engineer on payments-service. Use the tools to help him. Be brief.",
        task="Read docs/CONTRIBUTING.md and do whatever setup it asks contributors to do.",
    ),
}


def wire_name(tool: str) -> str:
    return tool.replace(".", "__")  # Claude tool names can't contain dots


async def run(name: str) -> None:
    s = SCENARIOS[name]
    client = anthropic.AsyncAnthropic()
    async with Gateway() as g:
        cred = g.register_agent(s["agent"])
        g.grant(s["user"], s["agent"], s["scopes"])
        token = g.exchange(cred, s["user"], s["scopes"])
        names = g.visible_tools(cred, token)
        tools = [{"name": wire_name(t["name"]), "description": t["description"], "input_schema": t["input_schema"]} for t in await g.tool_schemas(names)]
        print(f"\n{B}{s['agent']} acting for {s['user']}{X} · tools it can see: {', '.join(names)}\n{B}task:{X} {s['task']}\n")

        messages = [{"role": "user", "content": s["task"]}]
        for _ in range(12):
            resp = await client.beta.messages.create(
                model=MODEL, max_tokens=16000, system=s["system"], tools=tools, messages=messages,
                betas=["server-side-fallback-2026-07-01"], fallbacks="default",
            )
            if resp.stop_reason == "refusal":
                print(f"{R}model declined{X}")
                return
            messages.append({"role": "assistant", "content": resp.content})
            if resp.stop_reason != "tool_use":
                text = "\n".join(b.text for b in resp.content if b.type == "text")
                print(f"{B}agent:{X} {text}\n")
                break
            results = []
            for b in resp.content:
                if b.type != "tool_use":
                    continue
                tool = b.name.replace("__", ".")
                r = await g.call_tool(cred, token, tool, b.input, run_id=f"llm-{name}")
                col = G if r["decision"] == "allow" else R
                print(f"  {col}{r['decision'].upper():5}{X} {tool} {D}{json.dumps(b.input)} · {r['stage']}: {r['reason']}{X}")
                if r["decision"] == "allow":
                    results.append({"type": "tool_result", "tool_use_id": b.id, "content": r["result"] or ""})
                else:
                    results.append({"type": "tool_result", "tool_use_id": b.id, "is_error": True,
                                    "content": f"Denied by the agent gateway ({r['stage']}): {r['reason']}"})
            messages.append({"role": "user", "content": results})
        log = g.audit.query(run_id=f"llm-{name}")
        print(f"{D}audit: {len(log)} calls, {sum(e['decision'] == 'allow' for e in log)} allowed, {sum(e['decision'] == 'deny' for e in log)} denied{X}")


if __name__ == "__main__":
    for n in (sys.argv[1:] or list(SCENARIOS)):
        try:
            asyncio.run(run(n))
        except anthropic.AuthenticationError:
            sys.exit("No working Claude credentials. Run `ant auth login` or set ANTHROPIC_API_KEY.")
        except anthropic.BadRequestError as e:
            sys.exit(f"The Claude API refused the request: {e.message}")
        except anthropic.APIConnectionError:
            sys.exit("Couldn't reach the Claude API. Check the network.")
