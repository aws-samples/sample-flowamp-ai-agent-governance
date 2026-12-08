# Agent status

## Agent status

Every agent has one **operating status** that says what it is doing right now and whether that is
acceptable. It is derived from separate dimensions, each with its own owner:

| Dimension | Question | Decided by |
|---|---|---|
| **Authorization** | May this agent run in your estate? | People, in FlowAMP (Awaiting review, Authorized, Suspended, Rejected, Retired) |
| **Listing** | May others find and reuse it? | Curators, in AWS Agent Registry (Not listed, Draft, In review, Listed, Listing declined, Delisted) |
| **Platform** | Is it running? | The platform it runs on |
| **Conditions** | Is something wrong right now? | Computed: owner, compliance, enforcement, quarantine |

Authorization comes first: an agent must never be listed before it is authorized, and one that is
counts as a Violation. Once authorized, **every agent must be listed** in AWS Agent Registry, which is
how people find and consume agents: an authorized agent that is not listed, or whose listing is still
in review, declined or delisted, needs Attention. Any agent can be listed, including those
auto-detection does not see (Microsoft Foundry, Bedrock Agents Classic): create an `AGENT` or `CUSTOM`
record for it and set `customMetadata.flowampPlatformId` to the agent's platform ARN or resource id,
so FlowAMP can link the record to the agent. Which registries are read, and how records are matched,
is described in [Connect AWS Agent Registry](connectors/agent-registry.md#connect-aws-agent-registry).

The operating status is the most severe of these states, with every contributing reason kept:

| Status | Meaning |
|---|---|
| **Violation** | Running although it is rejected, retired or suspended, or Listed in AWS Agent Registry (an approved record) without being authorized |
| **Blocked** | An enforcement point is stopping it (quarantine, a budget hard stop, a policy), or a blocking compliance control fails (a control on the blocking list, or any Security Hub finding rated CRITICAL, on the agent's own resources; evidence older than 8 days never blocks) |
| **Unapproved** | Running while still awaiting review |
| **Stopped** | Not running: stopped or failed on its platform (the platform's reading is shown), or not authorized to run (awaiting review, suspended, rejected, retired) |
| **Attention** | Serving, with a requirement unmet: not listed, listing in review, declined or delisted; no owner; AWS compliance controls failing; marked non-compliant; spend data not current |
| **Operating** | Every requirement met: authorized, listed, owned, not known to be stopped or failed, no failing compliance controls (shown with "?" when the platform reading is unknown) |

**Category** is a business classification (Operations, Finance & Trading, Security & Compliance, ...)
that people set on the agent, like its owner. Discovery never sets or changes it, and an edit locks it
against later syncs. Agents without one are shown as Uncategorized; the Overview groups the fleet by it.

The status engine also evaluates per-agent budgets and throttling (budget stop, near or over budget,
throttled), but this release writes no budget, spend or throttling inputs, so those reasons do not
appear yet.

A platform reading that is unknown or older than 13 hours never counts as running, stopped or failed:
it cannot raise a Violation, and it cannot make an authorized agent Stopped. An agent that is not
authorized and not known to be running is Stopped. The status is marked with "?" whenever an input
is unknown or stale. Inputs go stale after: platform reading 13 hours, spend 15 minutes, compliance
evidence 8 days.

An agent cannot be authorized without a named owner: the lifecycle API returns `422` unless the
agent has an owner or the request supplies one, and an owner supplied this way is locked against
discovery.

The rules live in one package,
`assetsSrc/agents/_shared/flowamp_status`, vendored into every function that changes an input. Each
of those functions recomputes the agent after its own write and stores the result: lifecycle, owner
and field edits; discovery (the scanner and every connector); AWS Agent Registry syncs and events;
the compliance evidence pass; a change to the compliance blocking list (re-evaluates every agent);
and applying the enforcement gate. A change of status appends an `operating-status-changed` event
(severity warning for Violation and Blocked). The `status-sweeper` Lambda recomputes every agent every 15 minutes
for what changes with time alone, such as an input going stale.

## Platform run state

The **Platform** check is whether the agent is running, as the platform that hosts it reports it. The
Agents page shows it in the agent's panel, with its age.

Every platform reports run state in its own vocabulary, so discovery normalizes it to four buckets
and keeps the platform's own string for the tooltip:

| Bucket | AgentCore runtime / harness (`status`) | Bedrock Agents Classic (`agentStatus`) | Microsoft Foundry (`state`) |
|---|---|---|---|
| `running` | `READY` | `PREPARED` | `enabled` |
| `stopped` | `DELETING` | `NOT_PREPARED`, `DELETING` | `disabled` |
| `failed` | `CREATE_FAILED`, `UPDATE_FAILED`, `DELETE_FAILED` | `FAILED` | latest version not `active` |
| `unknown` | `CREATING`, `UPDATING` | `CREATING`, `PREPARING`, `UPDATING` | anything else |

Agents found only through AWS Agent Registry: an auto-detected record reads `running` (`DETECTED`) as
of the sync that saw it; a manual record reads `unknown`.

Transitional states map to `unknown` deliberately. `CREATING` is neither running nor stopped, and
forcing it into either bucket would raise a finding on every ordinary deploy.

An `unknown` reading never counts as running or stopped: a connector that reports no run state, or a
status a platform adds later, leaves the status computed without it (marked "?") rather than raising a
Violation or Stopped reading across the fleet. Where FlowAMP's decision and the platform disagree
(rejected but still running, for example), the status says so directly: that is a **Violation**.

Two limits worth knowing. First, **platform status is a sample, not a live read**: it refreshes when
discovery runs: every 6 hours (the connector sync for Microsoft Foundry, org discovery and AWS Agent
Registry, and the discovery-scanner's own schedule for agents in this account) and whenever someone
chooses **Discover agents**, so a reading can be hours old. The agent's panel shows when it was checked and labels it stale after 13 hours,
when it stops counting toward the status. Activating an agent re-reads its state live first, for same-account AWS
agents only, since cross-account and Foundry agents sit behind credentials the read path does not
hold. Second, FlowAMP is **read-only** here: it reports the disagreement and links to the platform's console,
and never starts, stops or deletes an agent to resolve it.

> **Foundry hosted agents' session state is deliberately not reported.** Foundry's sandbox lifecycle
> is Active / Idle / Resumed **per session**, with a configurable idle timeout defaulting to 15
> minutes, so a value sampled every 6 hours would read idle for a busy agent and flap for reasons
> unrelated to governance. Only agent-level fields are used: `state`, and the latest version's status (a version that is not
> `active` reads as failed). See
> [Hosted agents in Foundry Agent Service](https://learn.microsoft.com/azure/ai-foundry/agents/concepts/hosted-agents?view=foundry).

**Cross-account org discovery** (the `discovery-handler` Lambda) applies the same idea across the
organization: enumerate accounts, assume a role in each, list AgentCore harnesses and runtimes plus
any legacy Bedrock Agents Classic agents per region, and upsert them keyed
`native:<account>:<region>:<harness|agentcore|bedrock-agent>:<id>`. Because a
multi-account scan can exceed API Gateway's 29 s limit, the sync is **fire-and-forget** (returns
`202`, runs in a background self-invoke) and the UI polls the registry for results.

## Registering an agent by hand

**Agents → Register agent** creates a catalog record with the name, owner, category and
description you enter, in Awaiting review. For an agent that runs on AWS, also give its **AWS agent
ARN**: the AgentCore runtime or harness ARN, or the Bedrock Agents Classic agent ARN. You can add it
later from the agent's Status card (**Link to its AWS agent**).

- **With an ARN.** When discovery first finds that agent (the discovery scanner, or the org
  discovery connector for a member account), the discovered record takes over yours: owner,
  category, description, cost centre, business unit, tags, and your approval decision if you made
  one. Those fields are locked, so later scans keep them. Your record is then removed, so the
  catalog holds one row for the agent, and the Activity page shows the merge. Registering an ARN
  that is already in the catalog is refused; edit that agent instead.
- **Without an ARN.** The record is an agent on another platform. No discovery updates or retires
  it, so its Platform reads **Not linked** and it has no run state, cost, or AWS compliance
  evidence. FlowAMP's own governance checks (owner, approval) still apply.

Microsoft Foundry agents are not linked this way: the Foundry connector discovers them directly.
