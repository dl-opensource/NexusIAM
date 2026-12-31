# Service accounts and agent identity

This page covers **how** machine subjects are used; the administration interface is in [Non-human identity (NHI)](../console/nhi.md).

## Three kinds of machine subject

| Subject | Fits | Credential |
| --- | --- | --- |
| Service account | One system calling another, long-lived | A key pair, rotatable |
| API key | A static credential, suited to scripts, CI and third-party callbacks | A string with an identifiable prefix |
| Agent | A process that acts on behalf of a user and may call tools autonomously | A client secret, JWT, mTLS or an API key |

All three appear in subject-role bindings and in policy evaluation, sharing the same permission model as human users. The difference lies in the extra constraints: an agent additionally carries concurrency, rate, budget, tool allow list and delegation depth.

## Calling with a credential

```bash
# API key
curl -H 'X-Api-Key: nxi_ak_xxx' https://iam.example.com/open/v1/users

# Or a Bearer token
curl -H 'Authorization: Bearer <access_token>' https://iam.example.com/open/v1/me
```

Machine credentials travel an independent, stateless filter chain; no session is created.

## Tool-level admission

An agent's tool allow list and deny list are comma-separated pattern strings, with wildcards supported. The evaluation order is "deny first, then allow": a tool matching a deny pattern is simply unavailable.

```text
allowed_tool_patterns: crm:*, reporting:read
denied_tool_patterns:  crm:delete, *:*:admin
```

## Delegation

When a user hands part of their permissions to an agent, the effective scope is "the grantor's full set ∩ the requested scope". Anything beyond that rejects the whole grant; there is no silent narrowing.

Resolving the grantor's full set is itself fail-closed: when the allow list cannot be read it is treated as an empty set. The platform also checks that the delegatee's own policy is a subset of the granted scope, which prevents elevation that exists in name only.

Delegation chain depth is bounded by both a configured limit and a platform-wide limit. Each record carries its parent delegation and its depth, and revocation works level by level or in one action for the whole chain.

## Operations that require human approval

An agent can be configured with which operation patterns require human approval, used together with the policy engine's `STEP_UP`: a high-risk operation initiated by a machine becomes an open ticket rather than either executing outright or failing outright.

## Lifecycle and retention

| Event | Record |
| --- | --- |
| Creation, enablement, suspension, resumption, credential rotation, revocation | The agent lifecycle event table |
| Every call | The call log (subject, the user being represented, target, outcome, duration, consumption, rejection reason) |
| Usage | Aggregated by key and subject, with Top-N rankings |

Usage and call logs have their own retention period (90 days by default) and a cleanup task deletes them in batches. Both are operational metrics; they are not part of the audit chain, so cleaning them up is safe — exactly the opposite of the rule that audit records cannot be deleted.

## Related documents

| Topic | Document |
| --- | --- |
| Permission model | [Authorisation and policies](../console/authz.md) |
| Approval and auto-pass | [Governance and compliance](../console/governance.md) |
