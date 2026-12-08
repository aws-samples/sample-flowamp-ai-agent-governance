# FlowAMP: AI Agent Governance on AWS

FlowAMP is an agent management platform: it finds the AI agents running across your AWS organization
(and Microsoft Foundry), tracks who approved them, checks their compliance and cost, and can block
the ones nobody approved at your AgentCore gateways (opt-in). It deploys with AWS CDK into your own
account, in a US Region (see [Deploy](#deploy)).

It is a starting point, not a finished product: the defaults are demo-grade. Read
[Production hardening](docs/production-hardening.md) before relying on it.

## Architecture

![FlowAMP architecture](static/images/flowamp-architecture.png)

The diagram shows the default deployment with org discovery on. FlowAMP reads every member account through one
read-only role that trusts only the discovery function's role. When FlowAMP's account is the Security Hub
administrator, Security Hub carries every member account's findings, so no per-account compliance read is needed. The Cedar gate is optional
(`-c enableEnforcementWrite=true` to apply it), and the Microsoft Foundry connector does nothing until you configure
credentials.

## How FlowAMP governs an agent

| Check | Question | Who decides |
|---|---|---|
| **Authorization** | May this agent run here? | A person, in FlowAMP: *Awaiting review*, *Authorized*, *Suspended*, *Rejected* or *Retired*. Authorizing requires naming an owner. |
| **Listing** | May others find and reuse it? | Curators, in AWS Agent Registry: *Not listed*, *Draft*, *In review*, *Listed*, *Listing declined* or *Delisted* |
| **Platform** | Is it running? | The platform it runs on (AgentCore, Bedrock Agents, Microsoft Foundry), read by discovery; for Amazon EKS, from AWS Agent Registry auto-detection |
| **Conditions** | Is anything wrong right now? | Computed: an owner, compliance evidence, the enforcement gate, quarantine |

From those, FlowAMP gives the agent one **operating status**, the most severe that applies, with every
reason shown next to it:

| Status | Meaning | Typical reason |
|---|---|---|
| **Violation** | Running, or listed for reuse, without being allowed to | "Running although rejected", "Listed but not authorized" |
| **Blocked** | Something is stopping it right now | "Denied by policy" (the gate), "Quarantined", "Blocked by compliance: BedrockAgentCore.1" |
| **Unapproved** | Running, and nobody has reviewed it yet | "Running, awaiting review" |
| **Stopped** | Not running | "Awaiting review", "Rejected", or the platform's reading such as "Platform: CREATE_FAILED" |
| **Attention** | Running and authorized, but a requirement is unmet | "No owner", "Not listed in catalog", "2 controls failing: ..." |
| **Operating** | Every requirement met | |

**A typical path.** Discovery finds an agent already running: **Unapproved**. A person approves it and
names an owner (**Attention** until it is listed and passes its compliance checks, then **Operating**),
or rejects it (**Violation** while it keeps running, **Stopped** after). With the
[enforcement gate](docs/enforcement.md) on, an agent that is not authorized, or fails a blocking
[compliance](docs/compliance.md) check, is denied at your AgentCore gateways: **Blocked**. More in
[Agent status](docs/agent-status.md).

## What you get

| Page | What it does | Read more |
|---|---|---|
| **Overview** | Agents per operating status, what needs action, coverage, recent changes, compliance by framework | [Agent status](docs/agent-status.md) |
| **Agents** | The catalog: every agent with its operating status and reasons, owner, approval and listing; approve, reject, deactivate or decommission; assign owners; register an agent manually | [Agent status](docs/agent-status.md) |
| **AI Inventory** | Every AI resource AWS Security Hub lists across the organization (managed, self-hosted, external AI APIs), with the agents FlowAMP does not govern marked | [AI Inventory](docs/ai-inventory.md) |
| **Sources** | Where agents come from: this account, every account in the organization, AWS Agent Registry, Microsoft Foundry | [Organizations](docs/connectors/aws-organizations.md), [Agent Registry](docs/connectors/agent-registry.md), [Foundry](docs/connectors/microsoft-foundry.md) |
| **Enforcement** | Turns FlowAMP's authorization decisions into an AgentCore Gateway Cedar policy that blocks agents nobody authorized | [Enforcement](docs/enforcement.md) |
| **Compliance** | Evidence from AWS Security Hub CSPM and AWS Config conformance packs (NIST AI RMF, EU AI Act) plus FlowAMP's own checks, per framework and per agent; a blocking list | [Compliance](docs/compliance.md) |
| **Cost & Budgets** | Per-agent AWS spend from Cost Explorer in FlowAMP's account and, with org discovery, every member account | [Cost](docs/cost.md) |
| **Quality** | AgentCore online evaluations of agent sessions | [Evaluations](docs/evaluations.md) |
| **Activity** | The audit trail: decisions, status changes, discovery runs | |
| **Agent Chat** | Ask about the fleet in plain language; streamed answers, per-user history | [Agent Chat](docs/agent-chat.md) |

## Deploy

Prerequisites ([details](docs/deployment.md#prerequisites)):

- **Node.js 20+** and npm
- **[`uv`](https://docs.astral.sh/uv/)**, which packages the discovery-scanner's Python dependencies at synth time
- **AWS CLI v2** and credentials for the target account; for org discovery, the organization's
  management or delegated-admin account
- **A US Region** that is a source Region of the `us.anthropic.claude-sonnet-5` cross-Region
  inference profile: the agents use that US profile, so in another geography the deploy succeeds
  but chat and discovery fail on their first model call
- **Amazon Bedrock model access** to `us.anthropic.claude-sonnet-5`
- Optional, for compliance evidence: AWS Config, AWS Security Hub CSPM and conformance packs in the
  accounts you govern

```bash
export AWS_PROFILE=<your-profile> AWS_REGION=<your-region>
aws sts get-caller-identity      # confirm the account
cd cdk && npm install
npx cdk bootstrap                # once per account and Region
npx cdk deploy
```

Open the **`DemoUrl`** output and sign in as `flowadmin`; the password is in Secrets Manager (run the
**`LoginPasswordCommand`** output). On **Agents**, choose **Discover agents**.

Flags, outputs, the first run and API-only deploys: [Deploying FlowAMP](docs/deployment.md) and
[Configuration](docs/configuration.md).

## Setup checklist: what the deploy does not do

`cdk deploy` creates everything FlowAMP needs in its own account: every function role, the
management agent and discovery scanner, the evaluation execution role and the schedules. Tracing
for those agents is opt-in, because it needs CloudWatch Transaction Search (see the Quality rows). Data from other accounts, and some AWS services, need these steps. Each dashboard stays
empty, without an error, until its step is done.

| For | Do this | Where |
|---|---|---|
| Agents in member accounts (Agents, Sources) | Deploy [`cdk/member-role/flowamp-org-discovery-role.json`](cdk/member-role/flowamp-org-discovery-role.json) to every member account by StackSet, with `TrustedRoleArn` set to the `OrgDiscoveryCallerRoleArn` output. StackSets skip the management account: create a stack there too. Re-deploy it after upgrading FlowAMP; **Sources** marks an account whose role is outdated | Management or delegated-admin account |
| Compliance | Make FlowAMP's account the AWS Security Hub CSPM delegated administrator; run AWS Config recorders and the NIST AI RMF or EU AI Act conformance packs in each account | Organization |
| AI Inventory | Enable AWS Security Hub in each account and Region (**Management → Configurations → Security Hub** in the delegated administrator). AWS Config covers managed AI; Amazon Inspector and Amazon GuardDuty add self-hosted AI and external AI APIs | Delegated administrator |
| Cost & Budgets | Activate the `flowamp:agentId` cost-allocation tag in the payer account; Cost Explorer then needs 24 to 48 hours | Payer account |
| Quality, FlowAMP's agents | Deploy with `-c enableTransactionSearch=true` (turns on CloudWatch Transaction Search and agent tracing), or with `-c enableAgentTracing=true` where Transaction Search is already on. Then **Enable evaluations** on the Quality page | FlowAMP's account |
| Quality, your agents | Create online evaluation configs in the agent's own account. The agent must have tracing on (a TRACES log delivery to AWS X-Ray, the runtime's **Tracing** toggle) and its execution role needs `logs:PutResourcePolicy` on its log group, or it sends no spans | Each agent's account |

## Tear down

```bash
cd cdk && npx cdk destroy
```

This deletes everything the stack created, the DynamoDB table and its data included. It does not remove what FlowAMP wrote into other resources at run time: if you applied the
enforcement gate, remove FlowAMP's `flowamp_gate_` policies from your gateways' policy engines first,
or they keep denying calls. The `flowamp:agentId` tags on discovered agents, the activated
cost-allocation tag, Transaction Search (if enabled), the member-account StackSet role and the
Lambda log groups also stay.
Before production, switch stateful resources to `RETAIN` ([Production hardening](docs/production-hardening.md)).

## Repository layout

```
.
├── cdk/                              # CDK app (TypeScript)
│   ├── bin/cdk.ts                    # The app: the FLOWAMP stack, or SampleAgentsStack with -c samplesOnly=true
│   ├── lib/team-stack.ts             # The full FlowAMP stack
│   ├── lib/sample-agents.ts          # The 3 sample harness definitions, and the samples-only stack
│   ├── lib/agent-bundle.ts           # Synth-time packaging: the scanner's arm64 deps, shared packages into Lambdas
│   ├── lib/ai-inventory.ts           # The AI Inventory module: its function, role, schedule and routes
│   ├── lib/trace-delivery.ts         # Agent tracing: a TRACES delivery to AWS X-Ray per runtime (opt-in)
│   ├── member-role/                  # flowamp-org-discovery-role.json: the read-only role for member accounts (StackSet)
│   └── README.md                     # CDK details
├── assetsSrc/                        # Sources packaged as CDK assets
│   ├── lambda/                       # One directory per function:
│   │   ├── agent-handler/            #   the management agent's 8 read-only tools (behind AgentCore Gateway)
│   │   ├── ai-inventory/             #   AI Inventory: Security Hub AI inventory joined to the catalog
│   │   ├── api-handler/              #   chat: async jobs, streaming, per-user history
│   │   ├── data-handler/             #   the UI's data API
│   │   ├── discovery-handler/        #   org discovery, Foundry, Agent Registry, compliance evidence,
│   │   │                             #   enforcement; botocore_models/ bundles newer AWS API models
│   │   ├── discovery-scan-invoker/   #   starts the discovery-scanner runtime
│   │   ├── eval-provisioner/         #   creates AgentCore online evaluation configs
│   │   ├── finops-collector/         #   daily Cost Explorer collection, per account
│   │   ├── cost-tag-activator/       #   activates the cost-allocation tag (management account only)
│   │   ├── rai-scorer/               #   daily Responsible AI scores
│   │   ├── status-sweeper/           #   recomputes operating status every 15 minutes
│   │   ├── cognito-seed-user/        #   seeds the flowadmin user
│   │   └── seed-data/                #   demo catalog (seedSampleData=true only)
│   ├── agents/
│   │   ├── discovery-scanner/        # The one AgentCore Runtime FlowAMP deploys (harnesses are config in CDK)
│   │   └── _shared/                  # flowamp_tools, flowamp_status (copied into bundles at synth)
│   └── site/agent-management.html    # The single-page UI served through CloudFront
├── docs/                             # The documentation pages linked below
│   └── diagrams/                     # draw.io source of the architecture diagram
└── static/images/                    # PNG and SVG exported from it
```

## Documentation

| Topic | |
|---|---|
| Deploy, first run, sign-in, tear down | [docs/deployment.md](docs/deployment.md) |
| Every configuration flag | [docs/configuration.md](docs/configuration.md) |
| Architecture: components, models, observability | [docs/architecture.md](docs/architecture.md) |
| Connectors | [AWS Organizations](docs/connectors/aws-organizations.md) · [AWS Agent Registry](docs/connectors/agent-registry.md) · [Microsoft Foundry](docs/connectors/microsoft-foundry.md) |
| Agent status: the four checks, statuses, platform run states | [docs/agent-status.md](docs/agent-status.md) |
| Enforcement | [docs/enforcement.md](docs/enforcement.md) |
| Compliance | [docs/compliance.md](docs/compliance.md) |
| Cost | [docs/cost.md](docs/cost.md) |
| Agent Chat, history and memory | [docs/agent-chat.md](docs/agent-chat.md) |
| Evaluations | [docs/evaluations.md](docs/evaluations.md) |
| Production hardening and known limitations | [docs/production-hardening.md](docs/production-hardening.md) |
