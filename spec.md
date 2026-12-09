# Spec: agent-gateway (working name)

## What we are building
A gateway that sits between AI agents and the tools they call over MCP. Every call proves which agent is calling, which user it acts for, and what that user allowed; is checked against a readable Cedar policy; and is written to an audit log that can be filtered and replayed.

## Who it's for
Platform and security engineers asked to "make the agents safe" before an internal rollout, and researchers measuring how agents fail when they can write.

## Must-haves (binary)
1. **Agent identity.** Each agent registers and receives its own signed credential. No shared keys. A call with another agent's credential, a forged one or an expired one is denied.
2. **Delegated authorization.** A user grants an agent a set of scopes. The agent exchanges its credential for a short-lived delegated token (RFC 8693 shape: `sub` = user, `act.sub` = agent, `scope` = granted ∩ requested). Revoking the grant stops the next call immediately.
3. **Policy enforcement.** Every tool call is checked against `policies/*.cedar` (default deny). Scopes are the user's consent; policy is the company's rule; both must pass.
4. **Audit trail.** Every call, allowed or denied, is logged: agent, user, tool, argument hash, decision, stage, reason, matched policy ids, latency. A web view filters it; replay re-evaluates a logged call against the current policy.
5. **Eval.** At least 40 cases (allowed, forbidden, scope escalation, revoked, forged/expired/stolen tokens, argument limits, prompt injection through tool results). Pass rate reported in the README.

## Out of scope
- A real identity provider (a local mock signs tokens), real HR/finance/code systems (fake data), container or microVM isolation (each tool server runs in its own process; the README says what production adds), multi-tenant deployment, a hosted service.

## Definition of done
`make test` and `make eval` pass; `make demo` shows allowed calls, denials and an injection being blocked; `make serve` opens the audit view; README explains the problem, the design and the numbers.

---
## Infrastructure decisions
- **Database:** SQLite for the audit log (`data/audit.db`).
- **Backend:** Python 3.11, FastAPI, uv. MCP Python SDK 2.x. Cedar via `cedarpy`.
- **Frontend:** one static HTML page for the audit view, served by the gateway.
- **Auth:** mock IdP inside the gateway, HS256 JWTs (production: asymmetric keys, workload identity).
- **AI features:** demo agents use the Claude API (Sonnet 5.5) with a manual tool loop; the eval is deterministic and needs no model.
- **Packs:** `packs/enterprise` (HR, finance, code) for the demo; `packs/adbuying` stub for spend-control experiments; `packs/sponsored` comes with layer 2.
