# AI Inventory

The **AI Inventory** page lists every AI resource AWS Security Hub knows about across the
organization, and marks the agents among them that FlowAMP does not govern.

## What it shows

Security Hub's [AI inventory](https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-v2-ai-inventory.html)
(`GetResourcesV2` with `ResourceCategory = AI/ML`) covers:

- **Managed AI**, recorded by AWS Config: Amazon Bedrock (knowledge bases, data sources, agents),
  Amazon SageMaker (domains, endpoints, user profiles) and Amazon Bedrock AgentCore (runtimes,
  endpoints, memory, gateways, policy engines, evaluation configs, workload identities).
- **Self-hosted AI**, found by Amazon Inspector's SBOM analysis: models, agents and inference
  endpoints running on your own compute (`SelfHosted::AI::*`), each linked to its host.
- **External AI APIs** your workloads call, seen by Amazon GuardDuty DNS telemetry.

The page shows totals (AI resources, agents, agents not in the catalog, self-hosted AI, resources
with open findings), breakdowns by service, account and kind, and one table of every resource with
its account, Security Hub findings and catalog status. Click a total to filter the table.

**Not in catalog.** An AgentCore runtime (or its endpoint), an Amazon Bedrock agent or a self-hosted
agent is matched to a FlowAMP agent by ARN (the agent's platform ARN, a harness's backing runtime,
or the runtime id). One with no match is AI that runs without FlowAMP governing it. The count is
also the badge on the menu item. Resources that are not agents (memory, policies, models) show
no catalog status.

**Not covered.** Security Hub lists resources only for accounts where it is enabled. Accounts where
FlowAMP has agents but Security Hub returns nothing are named at the top of the page, so a short
list is never mistaken for a small estate. Enable AWS Security Hub in those accounts, as members of
the delegated administrator.

## How it works

A separate module, not part of the discovery function:

- `assetsSrc/lambda/ai-inventory/index.py`: one function with two entry points. **Collect** runs
  every 6 hours (EventBridge) and on **Refresh** (`POST /ai-inventory/refresh`, administrators):
  it pages through `GetResourcesV2` and stores a compact copy (no Config item) under the
  `FLOWAMP_AIINV` partition of the agent table. **Read** (`GET /ai-inventory`) returns that copy
  joined to the current catalog.
- `cdk/lib/ai-inventory.ts`: the construct (function, role, schedule, routes). On by default;
  `-c enableAiInventory=false` leaves it out.

The function reads Security Hub in FlowAMP's own account and Region. When that account is the
Security Hub delegated administrator, one call covers every member account, so no cross-account
role is used. Security Hub's resource inventory is Regional: deploy FlowAMP in the Region where
Security Hub runs for your organization.

**IAM.** `securityhub:GetResourcesV2` and `securityhub:GetResourcesStatisticsV2` (read-only, no
resource-level scoping), plus read and write on the agent table.
