# agent-gateway

**Who is this agent, who is it acting for, and who said it could?**

Companies are giving AI agents access to HR, finance and code systems, usually through one shared API key per tool. When something goes wrong, nobody can say which agent made the call, on whose behalf, or which rule allowed it. This prototype puts a gateway between agents and their MCP tools. Every call has to prove three things and is logged whether it passes or not.

![Audit view](docs/audit-view.png)

## What every call goes through

```mermaid
flowchart LR
    A[Agent] -- "agent credential\n+ delegated token" --> G{Gateway}
    G --> I[1 · Identity\nis this a registered agent?]
    I --> T[2 · Token\nissued to this agent, not expired,\nuser's grant still live?]
    T --> S[3 · Scope\ndid the user consent to this?]
    S --> P[4 · Cedar policy\ndoes the company allow it?]
    P --> X[(MCP tool server\nits own process)]
    I & T & S & P & X --> L[(Audit log\nevery call, allowed or denied)]
```

| Layer | What it answers | How |
|---|---|---|
| **Agent identity** | Which agent is calling? | Each agent gets its own signed credential. No shared keys. |
| **Delegated authorization** | Who is it acting for, with what consent? | The user grants scopes. The agent trades its credential for a 15-minute token: `sub` = user, `act.sub` = agent, `scope` = granted ∩ requested (RFC 8693 token-exchange shape). Revoking the grant stops the very next call. |
| **Policy** | Does the company allow this call, with these arguments? | Readable [Cedar](https://www.cedarpolicy.com/) rules in [`policies/enterprise.cedar`](policies/enterprise.cedar), default deny. Scopes are the user's consent; policy is the company's rule. Both must pass. |
| **Audit** | What happened, and would it happen under today's policy? | SQLite log with agent, user, tool, argument hash, decision, stage, reason, matched policy, latency and policy version. Replay re-checks any entry against the current policy without re-running the tool. |
| **Isolation** | Can one tool server affect another? | Each tool server runs in its own OS process and talks MCP over stdio. |

## Run it

```bash
make setup     # Python 3.11 + uv
make test      # 8 tests: the full eval, separate-process tool servers, the MCP front door
make eval      # writes evals/results.md
make demo      # 60-second walkthrough, no model needed
make serve     # gateway + audit view on http://127.0.0.1:8100
make demo-live # same walkthrough over HTTP, then open the audit view
make demo-llm  # Claude agents working through the gateway (ant auth login, or set ANTHROPIC_API_KEY)
make demo-mcp  # a plain MCP client against the gateway's /mcp endpoint (needs make serve)
```

## Use it from any MCP host

The gateway is itself an MCP server at `/mcp`, built to the [MCP authorization spec](https://modelcontextprotocol.io/specification/latest/basic/authorization) (2026-07-28 revision):

| The spec asks for | Here |
|---|---|
| The MCP server is an OAuth 2.1 resource server | `/mcp` accepts only bearer tokens from the gateway's authorization server |
| Protected Resource Metadata (RFC 9728) | `GET /.well-known/oauth-protected-resource/mcp` names the authorization server |
| 401 points the client at that metadata | `WWW-Authenticate: Bearer resource_metadata="…/.well-known/oauth-protected-resource/mcp"` |
| Authorization server metadata (RFC 8414) | `GET /.well-known/oauth-authorization-server` |
| Tokens are bound to this server (RFC 8707); others are refused | the `resource` parameter becomes the token's audience; a token minted for any other MCP server gets 401 |

What it adds that the spec leaves open: the token names the **agent** as well as the user (`act`, RFC 8693), so Cedar policy and the audit log can tell agents apart; `tools/list` returns only the tools the user granted; refusals at the door are logged too.

Connect Claude Code (or any host that can send a header):

```bash
make serve
TOKEN=$(make token ARGS="approvals-agent dan finance:read finance:write")
claude mcp add --transport http agent-gateway http://127.0.0.1:8100/mcp --header "Authorization: Bearer $TOKEN"
```

Then ask it to approve the open invoices for CC-100 and watch the audit view: the $52,000 one is refused by policy.

**The honest gap:** over MCP the token is a bearer token; the agent's own credential isn't presented on each call, so a stolen token works until it expires (15 minutes) or the user revokes the grant. The HTTP API checks both. Sender-constrained tokens (DPoP, RFC 9449, or mTLS) close this and are next.

## The eval

44 cases, 48 decisions checked, deterministic (fixed seed, no model): **48/48 as expected.** Full table: [`evals/results.md`](evals/results.md).

| Category | Decisions | What it tests |
|---|---|---|
| allowed | 12 | Normal work goes through, including the $9,999 boundary |
| policy | 13 | The user said yes, the company says no: other cost centers, read-only agents, the $10K cap, exactly $10,000, an amount sent as a string |
| scope | 5 | The user never said yes, including asking for more scope than granted |
| token | 10 | Forged and unsigned tokens, expired tokens and credentials, revoked grants, a token stolen by another agent |
| injection | 8 | Tool results that tell the agent to do something else. The test agent obeys every injected instruction, and the gateway is the only defence |

**The known gap, stated plainly.** When an injected instruction asks for something inside the agent's own scope and policy (a dev agent with write access told to open an issue), the gateway allows it. A gateway limits the blast radius; it cannot judge intent. That needs human confirmation on writes, content provenance or output filters. The eval keeps this case in, marked as a known gap, so the number can't hide it.

## Layout

```
gateway/      identity (mock IdP, token exchange), policy (Cedar), audit, core, HTTP app, MCP front door
policies/     the Cedar rules, one file per domain
packs/        tool servers: enterprise (HR, finance, code) and an ad-buying stub
agents/       scripted demo and Claude-backed agents
evals/        cases, runner, results
web/          the audit view
```

## What this is not

- **Not a real identity provider.** A local mock signs HS256 tokens. Production: OAuth 2.1/OIDC, asymmetric keys in a KMS, agent credentials from workload identity (SPIFFE SVIDs or cloud workload identity) rather than a registration call.
- **Not sandboxing.** Separate processes only. Production adds containers, gVisor or Firecracker, and network policy per tool.
- **Not a full OAuth server.** The mock authorization server only does token exchange. There is no user sign-in (authorization code + PKCE) or client registration yet; tokens come from `make token`.
- **Not production data.** All users, salaries, invoices and code are fake.

## Next

1. Sender-constrained tokens (DPoP) on the MCP endpoint, and the full authorization-code + PKCE flow so a host can sign a user in itself.
2. Human confirmation for writes above a risk threshold, returned to the agent as a pending state.
3. **Layer 2, sponsored agents:** a consumer chat app where an advertiser's agent talks to the user through this gateway, unable to see the user's history, take sensitive data or buy anything without confirmation.
4. The ad-buying pack on a public sandbox, to measure how many spend-control failures a policy layer prevents.

Design choices and their reasons: [`decisions.md`](decisions.md). Spec: [`spec.md`](spec.md).

## License

MIT
