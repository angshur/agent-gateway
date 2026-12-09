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
make test      # 17 tests: the eval, process isolation, MCP, and the full sign-in flow driven by the official MCP SDK client
make eval      # writes evals/results.md
make demo      # 60-second walkthrough, no model needed
make serve     # gateway + audit view on http://127.0.0.1:8100
make demo-live # same walkthrough over HTTP, then open the audit view
make demo-llm  # Claude agents working through the gateway (ant auth login, or set ANTHROPIC_API_KEY)
make demo-mcp  # a plain MCP client against the gateway's /mcp endpoint (needs make serve)
```

## Use it from any MCP host

The gateway is itself an MCP server at `/mcp`, with its own authorization server, built to the [MCP authorization spec](https://modelcontextprotocol.io/specification/latest/basic/authorization) (2026-07-28 revision). Point any MCP host at it and the host signs you in through the browser:

```bash
make serve
claude mcp add --transport http agent-gateway http://127.0.0.1:8100/mcp
# in Claude Code: /mcp → agent-gateway → Authenticate. Sign in as bob, password: demo
```

![Sign-in and consent](docs/sign-in.png)

| The spec asks for | Here |
|---|---|
| MCP server as an OAuth 2.1 resource server | `/mcp` accepts only tokens from the gateway's own authorization server |
| Protected Resource Metadata (RFC 9728), and a 401 that points to it | `/.well-known/oauth-protected-resource/mcp`; `WWW-Authenticate: Bearer resource_metadata="…"` |
| Authorization server metadata (RFC 8414) | `/.well-known/oauth-authorization-server` |
| Authorization code with PKCE | S256 only; codes are single-use and live 60 seconds; redirect addresses must match what the app registered |
| Issuer on the authorization response (RFC 9207) | every redirect carries `iss` |
| Tokens bound to this server (RFC 8707) | `resource` becomes the token's audience; a token for any other server gets 401 |
| Client registration | dynamic registration (RFC 7591, public clients) and admin pre-registration |
| Refresh tokens | rotated on every use; reusing an old one is treated as theft and ends the grant |

**What it adds for agents, which the spec leaves open:**
- **Every app is an agent.** An admin can pre-register an app as a known agent (`approvals-agent`), or vet one that registered itself. An app that registered itself and isn't vetted gets least privilege from company policy (rule `U1`: read code, nothing else), whatever the user ticks on the consent screen. The test suite proves it: the user grants finance access, the unvetted app is still refused.
- **The token names the agent as well as the user** (`act`, RFC 8693), so policy and the audit log can tell agents apart.
- **`tools/list` shows only what the user granted.**
- **Users can see and revoke their agents** at `/account`. Revoking stops the next call and kills the refresh token.
- **Refusals at the door are audited** too.

**Admin.** Registering agents, writing grants directly and the audit view need the admin key: `ADMIN_KEY`, or a random key the server writes to `data/admin.key` (owner-only) on first run. The audit view asks for it in the browser (user `admin`, password the key).

**Scripts and tests** can skip the browser: `make token ARGS="approvals-agent dan finance:read finance:write"` mints a token through RFC 8693 token exchange, and `make demo-mcp` runs a plain MCP client.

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
gateway/      identity, policy (Cedar), audit, core, HTTP app, MCP front door, oauth (sign-in, consent, registration, tokens)
policies/     the Cedar rules, one file per domain
packs/        tool servers: enterprise (HR, finance, code) and an ad-buying stub
agents/       scripted demo and Claude-backed agents
evals/        cases, runner, results
web/          the audit view
```

## What this is not

- **Not a real identity provider.** A local mock signs HS256 tokens. Production: OAuth 2.1/OIDC, asymmetric keys in a KMS, agent credentials from workload identity (SPIFFE SVIDs or cloud workload identity) rather than a registration call.
- **Not sandboxing.** Separate processes only. Production adds containers, gVisor or Firecracker, and network policy per tool.
- **Not your identity provider.** Users sign in against a mock directory with one demo password (`DEMO_PASSWORD`, default `demo`). Production federates sign-in to the company IdP (OIDC) and never sees a password.
- **Not persistent.** Registered apps, grants and refresh tokens live in memory; a restart signs everyone out and apps re-register. The audit log is the one thing on disk.
- **Bearer tokens, not sender-constrained.** Over MCP a stolen access token works until it expires (15 minutes) or the user revokes. DPoP (RFC 9449) is next. Client ID metadata documents (the spec's preferred registration) aren't supported yet; dynamic registration is.
- **Not production data.** All users, salaries, invoices and code are fake.

## Next

1. Sender-constrained tokens (DPoP), client ID metadata documents, and OIDC sign-in against a real IdP.
2. Human confirmation for writes above a risk threshold, returned to the agent as a pending state.
3. **Layer 2, sponsored agents:** a consumer chat app where an advertiser's agent talks to the user through this gateway, unable to see the user's history, take sensitive data or buy anything without confirmation.
4. The ad-buying pack on a public sandbox, to measure how many spend-control failures a policy layer prevents.

Design choices and their reasons: [`decisions.md`](decisions.md). Spec: [`spec.md`](spec.md).

## License

MIT
