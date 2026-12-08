# Connect your AWS organization

## Org discovery role

Cross-account discovery assumes one role, by name, in every other account in the organization,
and lists the agents there. The default role is **`FlowAMPOrgDiscoveryRole`**, a read-only role
you roll out from the template this repo ships:
[`cdk/member-role/flowamp-org-discovery-role.json`](../../cdk/member-role/flowamp-org-discovery-role.json).
It allows only read actions: listing agents (`bedrock:ListAgents`,
`bedrock-agentcore:ListHarnesses`, `bedrock-agentcore:ListAgentRuntimes`); enforcement coverage
(`GetHarness`, `GetAgentRuntime`, `ListGateways`, `GetGateway`, `ListPolicyEngines`, and the EKS Pod
Identity reads); per-agent cost (`ce:GetCostAndUsage` for that account's own spend, and
`bedrock-agentcore:ListTagsForResource` for each agent's cost tag); and enabled Security Hub
standards (`securityhub:GetEnabledStandards`, so the Compliance page drops standards you have
disabled in that account); and AgentCore Evaluations (`ListOnlineEvaluationConfigs`,
`GetOnlineEvaluationConfig`, `ListBatchEvaluations`, `GetBatchEvaluation`, `cloudwatch:ListMetrics`
and `cloudwatch:GetMetricData`, so the Quality page can show evaluations in that account). Its trust policy accepts only
FlowAMP's discovery Lambda role, matched with an `aws:PrincipalArn` condition. The FinOps collector
runs with that same role, so the trust policy names one role for both.

Org discovery is on by default (`-c enableOrgDiscovery=false` turns it off) and reads the Regions in
`-c orgDiscoveryRegions` (default: the stack Region). Writing the enforcement gate to a gateway in a
member account needs extra permissions on this role; see
[Applying the gate](../enforcement.md#applying-the-gate-opt-in). To give discovery agents to
find in a member account, deploy the sample agents there:
`npx cdk deploy -c samplesOnly=true SampleAgentsStack`.

CDK provisions only the calling side: the discovery Lambda gets `sts:AssumeRole` on
`arn:aws:iam::*:role/<orgDiscoveryRoleName>`. An account where the role does not exist, or does
not trust that Lambda role, is skipped and named in the connector's warning list.

**1. Deploy FlowAMP**, and note the `OrgDiscoveryCallerRoleArn` output.

**2. Roll the role out to member accounts** with a service-managed StackSet, so new accounts get it
when they join. Run this from the management account, or from an account registered as a
StackSets delegated administrator (add `--call-as DELEGATED_ADMIN` to both commands). IAM is
global, so one Region is enough:

```bash
aws cloudformation create-stack-set --stack-set-name FlowAMPOrgDiscoveryRole \
  --template-body file://cdk/member-role/flowamp-org-discovery-role.json \
  --parameters ParameterKey=TrustedRoleArn,ParameterValue=<OrgDiscoveryCallerRoleArn output> \
  --capabilities CAPABILITY_NAMED_IAM --permission-model SERVICE_MANAGED \
  --auto-deployment Enabled=true,RetainStacksOnAccountRemoval=false

aws cloudformation create-stack-instances --stack-set-name FlowAMPOrgDiscoveryRole \
  --deployment-targets OrganizationalUnitIds=<root or OU id> --regions <one Region>
```

A service-managed StackSet does not deploy to the management account. If FlowAMP runs in a
delegated-admin account and you want the management account's agents too, create one stack from
the same template there.

**3. Run discovery** from the UI (**Agents**, then **Discover agents**). **Sources** then shows
which accounts were read.

When FlowAMP runs in a **delegated-admin** account, `organizations:ListAccounts` must also be
callable from it, which needs an Organizations resource-based delegation policy. Without it the
connector reports "Cannot enumerate the organization" and stops before assuming anything.

**Using an existing admin role instead.** `-c orgDiscoveryRoleName=AWSControlTowerExecution` (or
`OrganizationAccountAccessRole`) works from the management account, since both roles trust
it. It is not recommended: both carry `AdministratorAccess` in every member account, for a handful of
read-only calls, and `cdk synth` prints a warning when you choose one.

**Who can trigger it.** Starting a sync (`POST /discovery/sync`) and saving, removing or testing a
connector require membership of the `flowamp-admins` Cognito group. The seeded `flowadmin` user
is a member. Other users can read everything but get a 403 for those actions. A user added to the
group must sign in again before the change takes effect.
