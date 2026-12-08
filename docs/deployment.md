# Deploying FlowAMP

## Prerequisites

- **Node.js 20+** and npm; **[`uv`](https://docs.astral.sh/uv/)** (vendors the discovery-scanner's arm64 Python dependencies at synth time).
- **AWS CLI v2**, used for the preflight checks below and for the optional cost-allocation tag and
  CloudFront invalidation steps.
- **AWS credentials** for the target account. For **org discovery**, that account must be the
  organization **management or a delegated-admin** account.
- **Optional, for compliance evidence:** AWS Config recording, AWS Security Hub CSPM and AWS Config
  conformance packs in the accounts you govern. See [Compliance](compliance.md#compliance).
- **A US Region.** The management agent and the discovery scanner call the
  `us.anthropic.claude-sonnet-5` cross-Region inference profile, which is invoked only from its US
  source Regions; deployed elsewhere, the stack completes but chat and discovery fail on the first
  model call. See [cross-Region inference](https://docs.aws.amazon.com/bedrock/latest/userguide/cross-region-inference.html).
- **Amazon Bedrock model access** for `us.anthropic.claude-sonnet-5` (Console → Bedrock → Model
  access). See [Which model is used, and where](architecture.md#which-model-is-used-and-where) for what stops
  working without it. Because that is a **cross-region inference profile** (the `us.` prefix), the
  entitlement is needed for the underlying model in the profile's regions, not only your deploy
  region.

## Deploy

All commands run from [`cdk/`](../cdk/). See [`cdk/README.md`](../cdk/README.md) for details.

FlowAMP takes its **account and region from your environment** (neither is pinned in
the code), so set them explicitly and confirm what you get before deploying:

```bash
export AWS_PROFILE=<your-profile>    # omit if you use the default profile
export AWS_REGION=<your-region>      # must match the region where you granted model access
aws sts get-caller-identity          # confirm the account you are about to deploy into
```

Then:

```bash
cd cdk
npm install
npx cdk bootstrap      # one-time per account AND region
npx cdk deploy
```

The outputs are listed under [Stack outputs](#stack-outputs).

If your account cannot create CloudFront resources, see [Deploying without the UI](#deploying-without-the-ui-no-cloudfront).

## What deploys by default

A bare `npx cdk deploy` is **live-only, no seed data**. It deploys:

- the platform (table, API, Cognito, UI) and the **two core AgentCore agents** (the management
  harness and the discovery-scanner runtime);
- **discovery** - single-account native (via the scanner) and cross-account **org discovery**
  (on by default);
- the **Cost Explorer FinOps collector** (on by default);
- the **Microsoft Foundry connector**, which stays inert until you configure one Azure tenant's
  credentials in the UI ([setup](connectors/microsoft-foundry.md#connect-microsoft-foundry));
- the **AWS Agent Registry** connector (`discoveryMode=hybrid`), which records where each agent is
  listed and creates catalog entries for registry-only agents such as Amazon EKS deployments;
- **schedules**: the connector sync (organization, Foundry, Agent Registry, compliance evidence,
  enforcement, member-account evaluations) and the in-account discovery-scanner, each every 6 hours, the AI Inventory collection every 6 hours, the operating-status sweep every 15 minutes, Responsible AI scoring
  daily, and Cost Explorer collection daily at 03:00 UTC. **Discover agents** runs the scanner on
  demand as well.

The **Agents** page shows discovered and registered agents, and **Cost & Budgets** shows Cost Explorer spend.
No demo catalog and no synthetic cost unless you opt in.

**Overview** is built from live data only: a count of agents in each operating status (click one to
open those agents), the agents that need action with their top reason, how many accounts and Regions
discovery covers, recent status changes, the fleet by category, and compliance by framework (the
share of agents passing each conformance pack, Security Hub standard and FlowAMP's own checks, from
the same evidence as the [Compliance](compliance.md#compliance) page).

The navigation groups the pages by purpose: **Overview**; **Fleet** (Agents, AI Inventory, Sources); **Governance**
(Enforcement, Compliance, Cost & Budgets); **Operations** (Quality, Activity); and **Assistant** (Agent Chat). **Sources**
lists the connectors and which AWS accounts the last organization sync could read. **Compliance** shows the
evidence per framework and per agent, and the Responsible AI scores. **Quality** shows AgentCore evaluations; **Activity** shows the audit trail, including every discovery run
and operating status change. **Agent Chat** answers questions about the fleet from the same data,
read-only, and keeps each user's own conversations in a **History** panel (see [Agent Chat](agent-chat.md#agent-chat)).

## First run

`cdk deploy` prints everything you need. Open the **`DemoUrl`** output and sign in as
**`LoginUsername`** (`flowadmin`) with the password described below.

### Get the sign-in password

The password is generated by AWS Secrets Manager during the deploy. It is not printed by
`cdk deploy`, stored in the stack outputs, or written to any log. To read it, run the command in
the **`LoginPasswordCommand`** output, with the same AWS credentials and Region you deployed with:

```bash
aws secretsmanager get-secret-value --region <region> \
  --secret-id <LoginPasswordSecretArn output> \
  --query SecretString --output text
```

If you no longer have the deploy output, look the command up from the stack:

```bash
aws cloudformation describe-stacks --stack-name FLOWAMP \
  --query "Stacks[0].Outputs[?OutputKey=='LoginPasswordCommand'].OutputValue" --output text
```

Or open **Secrets Manager** in the console, find the secret whose description is
*Password for the seeded FlowAMP demo UI user (flowadmin)*, and choose **Retrieve secret value**.

Reading it requires `secretsmanager:GetSecretValue` on that secret. The password stays the same
across later deploys. To change it, set the Cognito password directly with
`aws cognito-idp admin-set-user-password --user-pool-id <UserPoolId output> --username flowadmin
--password <new> --permanent`. Updating the secret value alone does not change the sign-in
password. The secret is deleted with the stack.

The catalog starts empty, because FlowAMP only ever shows agents that actually exist in your
account. To populate it, go to **Agents** and choose **Discover agents** - one button that
runs the native scanner and every configured connector. Allow a few minutes (a large fleet can take
up to ten): the scanner classifies each agent with an LLM, so rows appear progressively, and the agent
list refreshes itself every 30 seconds. **Discover agents** needs membership of the `flowamp-admins`
Cognito group, which the seeded `flowadmin` user has.

What you should see once it finishes:

- Every running discovered agent as **Unapproved** ("Running, awaiting review"). That is the point:
  an agent that is already running but has not been reviewed is the finding.
- **Unassigned** in the Owner column. Activating an agent requires naming an owner - the API refuses
  otherwise - which you can do from the agent's detail panel or as part of approving it.
- **Compliance** showing FlowAMP's governance checks only, until AWS Security Hub CSPM and an AWS
  Config conformance pack report on your AI resources ([prerequisites](compliance.md#compliance)), and **Cost &
  Budgets** empty: Cost Explorer needs the cost-allocation tag activated plus 24 to 48 hours to
  backfill.
- **Responsible AI** mostly empty. An agent with no guardrail activity and no CloudTrail events is
  reported as not scored rather than given a number, so scores appear once agents carry real traffic.

FlowAMP will also list **itself** - its management agent and its discovery-scanner are agents in your
account, and it does not exempt them.

## If the deploy fails before creating anything

Two failures that happen before any resource is created, and are about the environment rather than
the stack:

| Message | Cause |
|---|---|
| `Unable to resolve AWS account to use` | No credentials could be resolved. The CLI leaves the account and region unset when it cannot authenticate, so the error names the stack even though the session is at fault. Re-authenticate. |
| `SSM parameter /cdk-bootstrap/hnb659fds/version not found`, usually after several `could not be used to assume ...-role-<account>-<region>` warnings | The target region is not bootstrapped. Bootstrap it, or set `AWS_REGION` to one you did. The region inside those role names is the one CDK actually resolved, which is the quickest way to see the mismatch. |

## Stack outputs

`cdk deploy` prints the stack outputs: `DemoUrl`, `ApiUrl`, `LoginUsername`, `LoginPasswordSecretArn`, `LoginPasswordCommand`,
`AgentTableName`, `ManagementHarnessArn`, `AgentManagementGatewayArn`, `UserPoolId`,
`DiscoveryScannerRuntimeArn` (unless `-c deployGovernanceAgents=false`), plus `OrgDiscoveryCallerRoleArn` (when `enableOrgDiscovery` is on, the
default), `FinopsCollectorFnName` (when `enableCostExplorer` is on, the default) and
`SampleAgentHarnessArns` (when `deploySampleAgents=true`). With `-c deployUi=false` there is no
`DemoUrl`; `ApiAllowedOrigin` and `UserPoolClientId` take its place.

The UI password is not an output. It lives in Secrets Manager; run the `LoginPasswordCommand`
output to print it (see [Get the sign-in password](#get-the-sign-in-password)).

## Redeploying a UI change

The stack does not invalidate the CloudFront cache on deploy, so that it never needs
`cloudfront:CreateInvalidation` on `*`. A deploy that changes `assetsSrc/site/` therefore uploads the
new file while viewers keep the cached one, which looks exactly like a deploy that did not take
effect. Invalidate it yourself, using the distribution behind the `DemoUrl` output:

```bash
aws cloudfront create-invalidation --distribution-id <id> \
  --paths "/agent-management.html" "/"
```

## Deploying without the UI (no CloudFront)

```bash
npx cdk deploy -c deployUi=false
```

Some accounts cannot create CloudFront resources at all. A service control policy that denies
`cloudfront:CreateOriginAccessControl`, for example, fails the whole stack rather than just the UI.
`-c deployUi=false` drops the site bucket, the distribution, the origin access control, the UI
upload and the site-bucket drain, and leaves everything else exactly as it is: the API, Cognito,
the agents, discovery, compliance and the scheduled jobs all still deploy and work.

What changes:

- **`DemoUrl` is not output.** `ApiUrl` is the entry point, and `ApiAllowedOrigin` plus
  `UserPoolClientId` are output instead, which is what you need to configure a front end yourself.
- **The API's CORS preflight allows any origin.** The distribution domain is the only origin the
  stack can name, and without a distribution there is nothing to name, so it falls back to `*`
  rather than guessing. CORS is not what protects this API: every data route carries the Cognito
  authorizer, and the UI authenticates with a bearer token rather than a cookie, so a page on
  another origin still has no credential to call with. If you host the UI at a known address,
  set it as both `allowedOrigins` (the preflight) and `corsAllowOrigin` (the handlers' own responses)
  in `cdk/lib/team-stack.ts`.

To serve the UI yourself, copy `assetsSrc/site/agent-management.html` to your own host and add a
`config.js` next to it with the values the stack normally generates:

```js
window.CHAT_API_URL = "<ApiUrl>chat";
window.COGNITO = { userPoolId: "<UserPoolId>", clientId: "<UserPoolClientId>", region: "<region>" };
window.DISCOVERY_SCAN_ENABLED = true;   // false with -c deployGovernanceAgents=false
window.SEED_SAMPLE_DATA = false;        // true shows the Labs pages (-c seedSampleData=true)
```

## Tear down

```bash
cd cdk
npx cdk destroy
```

Stateful resources use `RemovalPolicy.DESTROY`, so `destroy` removes the DynamoDB table and its data.
It does not remove what FlowAMP wrote into other resources at run time: if you applied the
enforcement gate, remove FlowAMP's `flowamp_gate_` policies from your gateways' policy engines first,
or they keep denying calls. The `flowamp:agentId` tags on discovered agents, the activated
cost-allocation tag, Transaction Search (if enabled), the member-account StackSet role and the
Lambda log groups also stay. (Change this before production; see [hardening](production-hardening.md#production-hardening).)
