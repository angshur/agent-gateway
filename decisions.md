# Decisions

## 2026-12-09 · Cedar, not OPA/Rego
Cedar policies read like sentences (`permit ... when ...`), are default-deny, can be validated against a schema, and evaluate in-process through `cedarpy` with no sidecar. OPA is more general and widely deployed in Kubernetes, but Rego is harder for a reviewer to read in a demo, and running OPA means a separate binary or server. For a gateway whose rules must be reviewable by security and product people, readability wins.

## 2026-12-09 · Scopes and policy are two separate checks
Scopes record what the **user** consented to. Policy records what the **company** allows. A call needs both. This is why a finance agent with a user's `finance:write` grant still can't approve a $50K invoice: the user said yes, the company said no.

## 2026-12-09 · Revocation is checked on every call, not only at token issue
Delegated tokens are short-lived (15 min), but a revoked grant must stop the next call, not the next token. The gateway looks up the grant id carried in the token on each call. Cost: one store lookup per call.

## 2026-12-09 · The gateway decides; it does not trust the agent's reading of a tool result
Prompt injection can't be fully prevented inside the model. The gateway's job is to limit the blast radius: whatever text an agent reads, the next call is still checked against the same scopes and policy.

## 2026-12-09 · Replay re-evaluates; it never re-executes
Replaying an audit entry runs the stored request against the current policy and reports whether the decision would change. It never calls the tool again, so replay is safe to run on writes.

## 2026-12-09 · Each tool server runs in its own process
Tool servers run as stdio subprocesses (`ISOLATION=process`, the default for serve and demo). Tests and the eval use in-process servers for speed (`ISOLATION=inproc`); one test runs the process mode. Production would add containers, gVisor or Firecracker and network policy per tool.

## 2026-12-09 · HS256 with a local secret
Good enough for a prototype. Production: asymmetric signing (EdDSA/ES256), keys from a KMS, agent credentials from workload identity (SPIFFE SVIDs or cloud workload identity) instead of a registration call.

## A new grant replaces the old one (Dec 9)
When a user grants the same agent twice, the newer grant revokes the older, and tokens minted under it fail on their next call. Found by the MCP tests: token exchange was silently picking the oldest live grant, so a user who widened (or narrowed) an agent's access got the old scopes. Replacing is the least surprising rule: consent is the user's latest decision.

## The MCP front door (Dec 9)
The gateway is also an MCP server at `/mcp`, following the MCP authorization spec (2026-07-28 revision): OAuth 2.1 resource server, Protected Resource Metadata (RFC 9728) at `/.well-known/oauth-protected-resource/mcp`, 401 with `WWW-Authenticate: Bearer resource_metadata=...`, and tokens bound to the endpoint as audience (RFC 8707). Additions beyond the spec: the token carries the acting agent (`act`, RFC 8693) so policy and audit know agent and user; `tools/list` shows only granted tools; refusals at the door are audited. Gap: over MCP the token is a bearer token (the agent's own credential isn't presented), so a stolen token works until expiry or revocation. Fix: sender-constrained tokens (DPoP, RFC 9449, or mTLS).

## Real sign-in for MCP hosts (Dec 9)
The gateway runs its own OAuth 2.1 authorization server: authorization code + PKCE (S256 only), RFC 9207 `iss`, RFC 8707 audience, dynamic registration (public clients) plus admin pre-registration, rotating refresh tokens with reuse detection, and an account page to revoke. Admin endpoints need a key.
- **Every OAuth client is an agent.** Self-registered apps become new agents in `unvetted-agents`, which Cedar rule U1 limits to reading code. Consent can't override policy; an admin vets an app to bind it to a known agent, and vetting revokes the app's old grants so users consent again under the new identity.
- **Mock directory with one demo password.** The point is the flow, not password storage; production federates to an OIDC IdP.
- **In-memory clients and tokens.** Simpler and honest for a prototype; a restart signs everyone out. The audit log stays on disk.
- **Not yet:** DPoP, client ID metadata documents (needs outbound fetches with SSRF guards).
