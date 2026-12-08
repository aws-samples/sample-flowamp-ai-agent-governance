# Cost (FinOps)

## FinOps: real cost from Cost Explorer

FinOps shows **real per-agent AWS spend** (no synthetic fallback):

- Agents carry the **`flowamp:agentId`** cost-allocation tag. FlowAMP's own stack tags its
  resources (the management harness `flowamp_management_agent`, the discovery scanner
  `flowampDiscoveryScanner`, everything else `platform`). In FlowAMP's account and Region the
  discovery scanner also tags every AgentCore runtime it discovers with its runtime name, unless the
  runtime already carries the tag: a value you set is kept. Harnesses, runtimes in other accounts or Regions, and Bedrock Agents Classic
  agents are not tagged by FlowAMP: tag them yourself. Any value works: the collector reads each
  agent's tag and attributes spend by that value. A harness without its own tag falls back to its
  backing runtime's.
- `finops-collector` runs daily (03:00 UTC). For every AWS account that holds agents it calls Cost
  Explorer in that account (member accounts through the org discovery role, `FlowAMPOrgDiscoveryRole` by
  default, when `enableOrgDiscovery` is on; Cost Explorer in one account sees only that account), one `GetCostAndUsage` query grouped by the tag and by
  service, and writes one `COST#<date>` row per agent per day with `source: cost-explorer`. Until any
  spend has been collected, each run reads the last 14 days; after that, the last 3. The two most
  recent days are kept as estimates because Cost Explorer revises them.
- The **Cost & Budgets** page shows tiles for 30-day spend, the last 7 days against the 7 before,
  agents with spend, agents with no cost data and the top agent; a daily chart by component
  (estimated days faded); spend by component, account and business unit; and every agent with its
  spend, mix and daily trend, or why it has none. **Refresh costs** (admins) runs the collector now,
  and **Export CSV** downloads the per-agent table.
- **Model token cost is usually not attributed.** Amazon Bedrock bills tokens to the model, not to
  the runtime that called it, so a runtime's tag does not carry them; most of an agent's real cost
  can sit outside FlowAMP's per-agent figure.
- **Some agents have no per-agent cost:** Microsoft Foundry (Azure costs are not collected), Amazon
  EKS (pod costs are not split per agent) and Bedrock Agents Classic (no cost tag).

### One-time setup: activate the cost-allocation tag

Cost Explorer only groups by a user-defined tag once the key is **activated** in Billing: a
**management/payer-account** action with AWS-side propagation delay:

1. Deploy (collector + tags + activator included by default). The activator best-effort-activates the
   key, but only succeeds once AWS has *discovered* it (up to ~24 h after first tagging); otherwise it
   logs an "activate manually" message and never fails the stack.
2. Once discovered, activate it (Billing console → **Cost allocation tags** → *User-defined* →
   `flowamp:agentId` → **Activate**, or CLI, always `us-east-1`):
   ```bash
   aws ce list-cost-allocation-tags --region us-east-1 \
     --query "CostAllocationTags[?TagKey=='flowamp:agentId']" --output table
   aws ce update-cost-allocation-tags-status --region us-east-1 \
     --cost-allocation-tags-status '[{"TagKey":"flowamp:agentId","Status":"Active"}]'
   ```
3. Allow **~24-48 h** after activation, and spend to accrue, before CE returns tag-grouped data.
   Until then the collector runs cleanly and writes nothing. This latency is normal AWS billing
   behavior, not a bug.

## How it works

`assetsSrc/lambda/finops-collector/index.py`, daily at 03:00 UTC (EventBridge), or on demand:

1. **Group agents by account.** Only agents with an AgentCore ARN (`platformArn`, or a harness's
   `backingRuntimeArn`) can carry the tag; terminal agents (retired, rejected) are skipped.
2. **Read each agent's tag value** with `bedrock-agentcore:ListTagsForResource`, from the harness or
   runtime, falling back to a harness's backing runtime. Cost Explorer groups spend by that value, and
   it is whatever the owner tagged, not FlowAMP's agent id. Two agents sharing a value cannot be told
   apart; the first keeps the spend.
3. **Query Cost Explorer in that account** (always the `us-east-1` endpoint): one `GetCostAndUsage`,
   `DAILY`, `UnblendedCost`, grouped by the tag and by `SERVICE`, filtered to "has the tag" as
   `Not` + `Tags MatchOptions ABSENT`, because a `Tags` filter without values is rejected with
   `ValidationException`. A member account is read
   through the org discovery role, which trusts only the discovery function's execution role, so the
   collector runs with that same role. With org discovery off, only FlowAMP's own account is read.
4. **Write `COST#<date>` rows**, one per agent per day, with `costTagValue`, `totalCost` and
   `costByComponent`. Until any spend has been collected each run reads 14 days, then 3. Days within the
   last 2 are written as `estimated` and rewritten; a `final` row is never overwritten (conditional
   put). `LimitExceededException` is re-raised so EventBridge retries.
5. **Record the outcome** on `FLOWAMP_PLATFORMS` / `PLATFORM#finops` (`lastSyncAt`, status, summary).

Service to component mapping:

| Component | Cost Explorer services |
|---|---|
| `modelInference` | Amazon Bedrock, Amazon Bedrock Service, any "(Amazon Bedrock Edition)" model |
| `agentCompute` | Amazon Bedrock AgentCore, AWS Lambda, Amazon EC2 (compute), Amazon ECS, Amazon EKS |
| `toolExecution` | AWS Step Functions, Amazon API Gateway |
| `storage` | Amazon S3, Amazon DynamoDB |

Anything else counts toward the total only; the Cost page shows it as *other*.

**On-demand refresh.** `POST /discovery/sync {"platforms": ["finops"]}` (admins only) makes the
discovery function start the collector asynchronously (`_request_finops_refresh`). A second request
within 120 seconds returns `already-running`; the last request time is kept on `PLATFORM#finops`.

**Tags FlowAMP sets.** The stack tags its own resources `platform`, the management harness
`flowamp_management_agent` and the discovery scanner `flowampDiscoveryScanner`; the scanner tags the
runtimes it discovers in FlowAMP's account and Region with their runtime names. A harness's backing runtime is created by the service and does not inherit
stack tags, so tag it yourself if its usage should be attributed.

**How the page aggregates.** It reads `GET /costs?days=30`, counts only `source: cost-explorer` rows,
takes the account from the agent's ARN and the business unit from the row's tags (or the agent's).

**Business unit and cost centre.** The collector reads them from the same resource tags as the cost
tag, first `flowamp:business-unit` / `flowamp:cost-center`, then `BusinessUnit` / `CostCenter` (or
`business-unit` / `cost-center`). It stamps them on each new cost row and copies them onto the agent
record where the field is empty; a value set in FlowAMP is never replaced. Days already settled
(older than two days) keep the business unit they were written with, so the page uses the agent's
for those.

**Budgets.** The status engine can act on a per-agent monthly budget (warn, throttle, stop), but FlowAMP
does not yet set budgets or collect live spend, so no budget condition appears today.
