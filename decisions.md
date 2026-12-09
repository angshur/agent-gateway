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
