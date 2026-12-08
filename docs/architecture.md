# Architecture and internals

## Overview

The architecture diagram is in the [README](../README.md#architecture).

## Agentic discovery

Discovery is *agent-driven*: the **`discovery-scanner`** is itself an AI agent that governs your
other agents:

1. **Trigger.** The UI **Discover** button → `POST /discovery/scan` → `discovery-scan-invoker`
   invokes the scanner runtime (`InvokeAgentRuntime`). An EventBridge rule also runs it every 6
   hours; a scheduled run stands down when a scan is already running, so the two never overlap.
2. **Discover.** The scanner enumerates all three execution surfaces in the account: harnesses
   (`ListHarnesses`), runtimes (`ListAgentRuntimes`) and legacy Bedrock Agents Classic agents
   (`bedrock-agent:ListAgents`). It classifies each as new, enrich, refresh or inactivate.
   AgentCore implements a harness *as* a runtime, so each harness also appears
   in `ListAgentRuntimes` under a `harness_<name>` backing name; those are skipped so one logical
   agent yields one registry row under its real name. The Classic pass is best-effort: if it fails,
   Classic rows are left alone rather than inactivated, since an errored listing is indistinguishable
   from an empty one.
3. **Classify (the agentic part).** For new/under-described agents it uses an LLM to infer
   `displayName`, `description`, `riskTier`, `capabilities` and `suggestedOwner` (never `category` or
   `owner`, which people set), and can invoke an agent to ask what it does. Rows with LLM-set fields
   are flagged `aiInferred: true`; every newly discovered agent lands as `pending-review` for a human
   to approve.
4. **Commit.** Writes normalized `INFO` rows + a baseline compliance assignment + `REVIEW#`/`MODEL#`
   rows to the single `AgentTable`, an `EVENT#` row per transition, and the platform run state; then
   recomputes each touched agent's operating status.

## How FlowAMP works

Agents are deployed two ways, and the distinction matters when adding your own:

- **Harness** (`AWS::BedrockAgentCore::Harness`): model, system prompt and tools declared as
  configuration; AgentCore runs the agent loop. No container, no code bundle. Used for the
  management agent and the sample workloads.
- **Runtime** (`agentcoreAlpha.Runtime` from `@aws-cdk/aws-bedrock-agentcore-alpha`, direct-code
  deploy): your own Python program, packaged as a
  zip with its arm64 dependencies vendored in at synth time by `cdk/lib/agent-bundle.ts`. Used for
  the discovery-scanner, which has custom tools, DynamoDB writes and cross-account calls that a
  harness cannot host.

> **Bedrock Agents Classic is not used.** It [entered maintenance mode on 2026-07-30](https://docs.aws.amazon.com/bedrock/latest/userguide/agents-classic-maintenance-mode.html):
> `CreateAgent` is refused in any account without prior Bedrock Agents usage, so a stack that
> created one could not deploy into a new account. FlowAMP still **discovers and governs** Classic
> agents you already run, since the read APIs remain available and existing agents keep working:
> in this account via the `discovery-scanner`, and in member accounts via org discovery.

| Component | Purpose |
|---|---|
| **DynamoDB** `AgentTable` | Single table (PK `agentId`, SK `sk`, PAY_PER_REQUEST, TTL attribute `ttl`: 90 days on `EVENT#` rows, 30 days on chat rows). Row types by `sk`: `INFO` (entity; also the stored operating status `operatingStatus`/`operatingReasons`/`operatingUncertain`/`listingStatus`, the Responsible-AI score fields written by `rai-scorer` and the `complianceSummary`), `ENFORCEMENT` (a gate denial that makes the agent Blocked), `EVIDENCE` (the agent's compliance evidence), `LISTING#` (where the agent is listed in AWS Agent Registry), `EVENT#`/`COST#`/`REVIEW#`/`MODEL#`, and `COMPLIANCE#` (the baseline framework assignment the scanner writes on discovery). Account-level compliance results live under the `FLOWAMP_COMPLIANCE` partition (`PACK#`, `SH#`). Connector configuration, including the compliance blocking list, lives under `FLOWAMP_PLATFORMS` (`PLATFORM#<name>`), and enforcement coverage under `FLOWAMP_ENFORCEMENT` (`GATEWAY#`). Chat history lives in one partition per user, `FLOWAMP_CHAT#<Cognito sub>`, with a `CONV#<sessionId>` row per conversation and a `JOB#<jobId>` row per turn (see [Agent Chat](agent-chat.md#agent-chat)). |
| **AgentCore harness: management agent** | Managed agent loop that answers questions over the table, calling the registry tools through the Gateway below. Model via an inference profile (`us.anthropic.claude-sonnet-5`). **Core, always deployed.** |
| **AgentCore: `discovery-scanner`** | Governance agent that enumerates AND LLM-classifies the account's agents across all three surfaces (AgentCore harnesses, AgentCore runtimes, Bedrock Agents Classic), writing enriched catalog rows. **Owns single-account native discovery. Deployed by default; `-c deployGovernanceAgents=false` removes it, and the `discovery-handler` then does native discovery without LLM enrichment.** |
| **AgentCore: 3 sample agents** | Optional customer-use-case harnesses (insurance claims triage, supply-chain analyst, service request intake) that give discovery genuine agents to find. Defined in `cdk/lib/sample-agents.ts`, shared with `SampleAgentsStack`. `deploySampleAgents=true`. |
| **AgentCore Gateway** | Exposes the `agent-handler` Lambda's eight read-only tools to the harness as MCP tools, with SigV4 inbound auth: `listAgents`, `getAgent`, `getFleetSummary`, `getCompliance`, `getAgentCompliance`, `getEnforcement`, `getCosts`, `listSources`. |
| **Lambda `agent-handler`** | The management agent's tools. Reads the same rows as the UI (operating status and reasons, compliance evidence, enforcement coverage and gates, `COST#` rows, connector status), returns compact bounded results, accepts an agent id or name, and never returns connector credentials. Read-only table access. 512 MB, with a 30-second in-memory cache so the several tool calls of one chat turn do not each rescan the table. |
| **Lambda `discovery-handler`** | Cross-account **org discovery**; the **compliance evidence** pass (Security Hub CSPM and Config conformance packs, see [Compliance](compliance.md#compliance)); the **Microsoft Foundry** connector, which sweeps one **Azure tenant** from a single service principal (subscriptions → Foundry accounts → projects → agents; live API calls, inert until you configure credentials; see [Connect Microsoft Foundry](connectors/microsoft-foundry.md#connect-microsoft-foundry)); the **AWS Agent Registry** connector (on the sync and on registry record events delivered by EventBridge through an SQS queue); **enforcement** coverage and the Cedar gate; the **evaluations** sync (online configs, batch runs and scores in every member account, see [Evaluations](evaluations.md)); native discovery when the scanner is not deployed; the simulated Okta/MuleSoft connectors (**off unless `seedSampleData=true`**, so a default deploy never writes agents you do not have); and the connector configuration API. Runs every 6h and on API routes. Async fire-and-forget for multi-account scans. |
| **Lambda `ai-inventory`** | Its own module (`cdk/lib/ai-inventory.ts`): reads the AWS Security Hub AI inventory (`GetResourcesV2`, `ResourceCategory = AI/ML`) from the delegated administrator every 6 hours and on **Refresh**, stores a compact copy under `FLOWAMP_AIINV`, and serves it joined to the catalog. See [AI Inventory](ai-inventory.md). `-c enableAiInventory=false` leaves it out. |
| **Lambda `discovery-scan-invoker`** | Bridges the UI **Discover** button, and a 6-hourly EventBridge schedule, to the `discovery-scanner` runtime (which has no API of its own). Backs `POST /discovery/scan`. Deployed only with `deployGovernanceAgents` (default). |
| **EventBridge rule + SQS queue (+ DLQ)** | `aws.agent-registry` `Registry Record *` events → SQS → `discovery-handler`, so listing and quarantine changes update within seconds. Not deployed with `-c discoveryMode=scan`. |
| **Lambda `eval-provisioner`** | Creates/enables/disables AgentCore **online evaluation** configs at runtime (one per core agent) via `bedrock-agentcore` control APIs, discovering each agent's live trace log group. Backs `POST /evaluations/enable` / `/disable`. Deployed only with `deployGovernanceAgents` (default). |
| **Lambda `finops-collector`** | Daily Cost Explorer pull in each account that runs agents (member accounts through the org discovery role), per-agent spend by each agent's `flowamp:agentId` tag value → `COST#` rows. |
| **Lambda `cost-tag-activator`** | CFN custom resource that best-effort activates the `flowamp:agentId` cost-allocation tag (management/payer account only). |
| **Lambda `rai-scorer`** | Daily job computing Responsible-AI scores from CloudWatch + CloudTrail signals. |
| **Lambda `status-sweeper`** | Recomputes every agent's [operating status](agent-status.md#agent-status) every 15 minutes, for reasons that change with time alone. |
| **Lambda `api-handler`** (`<stackName>-ChatHandler`) | Chat. `POST /chat` queues a turn and returns `202` with a job id; an asynchronous invocation of the same function (retries off, 180-second timeout) runs `InvokeHarness`, saves the partial answer and the tools used so far at most every 0.8 seconds, and stores the final answer with a per-chat trace (tools called, token counts). `GET /chat?jobId=` returns the job, only to the user who asked. It also serves each user's conversation history (list, reopen, delete). A turn can take longer than API Gateway's 29-second limit, so it is never answered synchronously. See [Agent Chat](agent-chat.md#agent-chat). |
| **Lambda `data-handler`** | REST backend for the UI's data/read + write routes (register, lifecycle, events, costs, compliance evidence, evaluation scores + readiness). |
| **Lambda `seed-data`** | CFN custom resource that seeds a demo catalog. Gated off by default (`seedSampleData`). |
| **Lambda `cognito-seed-user`** | Seeds the single demo UI user (`flowadmin`); replace it for production (see [Production hardening](production-hardening.md#production-hardening)). |
| **API Gateway** REST (Cognito-authorized) | `POST /chat`, `GET /chat?jobId=`, `GET /chat?view=conversations`, `GET /chat?conversation=<id>`, `DELETE /chat?conversation=<id>`; data routes `/agents` (+`POST` to register, `{id}` PATCH, `/lifecycle`, `GET /evidence`, `/evaluations`), `/compliance` (`?view=evidence` for account-level results and the blocking list, `?view=agents` for every agent's evidence), `/events`, `/costs`, `/enforcement`, `/evaluations` (+`/readiness`), `/aops` and `/access` (the Labs pages); `GET /ai-inventory`, `POST /ai-inventory/refresh` (with `enableAiInventory`); `POST /rai/score`; `POST /evaluations/enable`, `POST /evaluations/disable` (only with `deployGovernanceAgents`); `POST /discovery/sync`, `POST /discovery/scan` (only with `deployGovernanceAgents`), `GET /discovery/status`, `GET /discovery/platforms`; connector config `GET /discovery/connectors`, `PUT`/`DELETE /discovery/connectors/{platform}`, `POST /discovery/connectors/{platform}/test`, `POST /discovery/connectors/enforcement/apply` (applies the enforcement gate, returns `202`). `PUT /discovery/connectors/compliance` saves the compliance blocking list and `PUT /discovery/connectors/enforcement` the gateway list. |
| **S3 + CloudFront** | Hosts the static UI (`assetsSrc/site/agent-management.html`). Skipped by `-c deployUi=false`, which leaves an API-only deployment. |

## Which model is used, and where

FlowAMP uses exactly **one** foundation model: **`us.anthropic.claude-sonnet-5`**, a cross-region
inference profile. Online evaluations, if you enable them, additionally run AgentCore's built-in
evaluators, which use AWS-managed judge models (see [Evaluations](evaluations.md)). Nothing in the
stack can enable access to the model (Bedrock model access is an account-level setting with no
CloudFormation resource), so **you must enable it yourself before the
agentic features work** (Console → Bedrock → Model access). Because the `us.` prefix denotes a
cross-region inference profile, the entitlement is required for the underlying model in the profile's
regions, not only the region you deploy into. It also means the stack must be deployed in a US
Region: a geographic profile is invoked only from that geography's source Regions.

Two components invoke it, and each stops working entirely without access:

| Component | What it uses the model for |
|---|---|
| **Management harness** | Answers natural-language questions about the fleet through eight read-only tools (status, compliance, enforcement, cost, sources). Backs `POST /chat`. |
| **`discovery-scanner`** | Classifies and enriches discovered agents (`displayName`, `description`, `riskTier`, `capabilities`, `suggestedOwner`). |

The three optional sample workload agents (`deploySampleAgents=true`) use the same model.

The discovery-scanner is a Strands agent whose every invocation runs through the model's
tool-calling loop, so a missing entitlement is not a partial degradation of it - **native agent
discovery does not run at all**, and the registry stays empty of natively discovered agents.

`cdk deploy` still succeeds without the entitlement, because access is only checked when a model is
invoked. The failure appears later as `AccessDeniedException` in the agents' CloudWatch logs. These
features are unaffected and need no model access:

- the agent registry, manual registration, lifecycle and review workflow, and the whole UI;
- the **Microsoft Foundry** connector and the connector configuration API (plain Lambdas over HTTPS);
- cross-account **org discovery** (boto3 control-plane reads only);
- the **FinOps** collector (Cost Explorer) and the **Responsible-AI scorer** (CloudWatch + CloudTrail);
- **compliance evidence** (Security Hub CSPM and Config conformance packs, read by a Lambda).

## The core AgentCore agents

A default `cdk deploy` includes two core agents, deployed two different ways:

- **Management agent, a HARNESS** (`AWS::BedrockAgentCore::Harness`). Model, system prompt and
  tools are declared as configuration and AgentCore runs the agent loop, so there is no container
  and no code bundle. Its tools are the `agent-handler` Lambda's eight read-only operations, exposed
  as MCP tools through an AgentCore **Gateway**. The UI reaches it through the chat Lambda
  (`<stackName>-ChatHandler`), which runs each turn as an asynchronous job and keeps each user's
  conversation history; see [Agent Chat](agent-chat.md#agent-chat).
- **`discovery-scanner`, a RUNTIME**, via **direct code deployment** (a zip of code + arm64
  dependencies, vendored by `lib/agent-bundle.ts` using `uv`). No Docker, no ECR, but **`uv` is
  required** on the machine running `cdk deploy`. It stays a runtime because it is a real Python
  program with custom tools, DynamoDB writes and cross-account calls, which a harness cannot host.

Compliance is not an agent: the `discovery-handler` Lambda reads AWS Security Hub CSPM findings and
AWS Config conformance pack results and joins them to agents (see
[Compliance](compliance.md#compliance)).

## Observability

- **Spans.** The discovery-scanner runtime re-execs itself under the ADOT auto-instrumentation entry
  point (AgentCore direct-code deploy runs a bare `python main.py`), guarded by
  `AGENT_OBSERVABILITY_ENABLED`; the observability environment is set on that runtime in
  `cdk/lib/team-stack.ts`. Harnesses emit spans without any setup.
- **Transaction Search** (`-c enableTransactionSearch=true`) is an account and Region setting. The stack
  adds a CloudWatch Logs resource policy, then a custom resource that calls
  `UpdateTraceSegmentDestination` and polls `GetTraceSegmentDestination` until it reads CloudWatchLogs and
  ACTIVE (the update is asynchronous; 10-minute timeout). It does not use
  `AWS::XRay::TransactionSearchConfig`, an account-wide singleton whose Create fails with
  `AlreadyExists` where it is already enabled. Delete is a no-op, so tearing the stack down leaves the
  setting as it was.

## Bundling the runtime

`cdk/lib/agent-bundle.ts` builds the discovery-scanner's direct-code zip at synth time: it copies the
agent source and the shared packages (`flowamp_tools`, `flowamp_status`), then vendors its dependencies
for the runtime's platform without Docker:

```bash
uv pip install --python-platform aarch64-manylinux2014 --python-version 3.12 \
  --target <bundle> --only-binary=:all: -r requirements.txt
```

`boto3>=1.40` is required for the `bedrock-agentcore-control` API. The same module copies
`flowamp_status` into the Lambda bundles that evaluate operating status.

## Repository layout

See [Repository layout](../README.md#repository-layout) in the README.
