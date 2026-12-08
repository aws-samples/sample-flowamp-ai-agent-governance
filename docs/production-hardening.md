# Production hardening and known limitations

## Production hardening

This deploys real infrastructure, but the defaults are demo-grade. Before production:

- **Data durability:** every stateful resource (DynamoDB table, S3 buckets) uses
  `RemovalPolicy.DESTROY`, so `cdk destroy` deletes your data. Switch to `RETAIN` + enable
  point-in-time recovery on the table.
- **Authentication:** the UI uses one seeded Cognito user (`flowadmin`, self-signup disabled).
  Replace with your corporate IdP / SSO federation and remove the seeded user. MFA is not enforced
  and Cognito advanced security is not enabled; require both. The **Sign in with Corporate SSO**
  button on the sign-in page is a placeholder until you federate your IdP to the user pool.
- **Edge protection:** no WAF is attached to CloudFront or API Gateway - add AWS WAF for a
  public-facing deployment. The distribution uses the default CloudFront certificate (TLSv1
  minimum); attach an ACM certificate with a TLSv1.2+ security policy and enable access logging.
- **Org discovery least privilege:** the default member role is read-only and trusts only the
  discovery Lambda's role (see [Org discovery role](connectors/aws-organizations.md#org-discovery-role)). If you switch to
  `AWSControlTowerExecution` or `OrganizationAccountAccessRole`, FlowAMP holds `AdministratorAccess`
  in every member account. The stack's own `sts:AssumeRole` grant is scoped to the one role *name*
  either way.
- **Admin actions:** connector and enforcement configuration (including applying the gate) and every
  discovery or cost sync require the `flowamp-admins` Cognito group. Lifecycle decisions (approve,
  reject, decommission), owner edits and agent registration are open to every signed-in user; add a
  group check in `data-handler` if only reviewers may decide. Map the admin group to your IdP's
  administrator group when you federate sign-in.
- **Enforcement write access:** `-c enableEnforcementWrite=true` grants the discovery function write
  access to every AgentCore policy engine and gateway in the account, plus `iam:PassRole` on any role
  passed to AgentCore. Scope those resources to the gateways you enforce before production.
- **Lambda logging role:** functions use the AWS-managed `AWSLambdaBasicExecutionRole`; replace it
  with a scoped customer-managed policy.

## Known limitations

- **The Okta and MuleSoft connectors are simulated, and therefore disabled by default:** they
  return illustrative data (tagged `source: external-connector`), not API results, and run
  only under `-c seedSampleData=true`, so a normal deploy never puts an agent you do not own into the
  catalog. Implement the real API calls in `discover_okta` / `discover_mulesoft`
  (`assetsSrc/lambda/discovery-handler/index.py`) for platforms you use, then remove them from
  `SIMULATED_CONNECTORS`. The Microsoft Foundry connector is already real and is not gated
  this way.
- **Microsoft Foundry agents are governed as registry entries only.** Discovery, lifecycle and review
  work; the AWS-specific analytics do not, because the underlying signals do not exist for an
  Azure-hosted agent. Note also that **Foundry records no owner for an agent**, so discovered agents
  arrive as `Unassigned` for a reviewer to assign. Each agent's own Entra identity is captured as
  platform metadata, but it is the identity the agent authenticates as, not an accountable owner, so
  it is deliberately not shown in the Owner column.
  - **No per-agent cost, so Foundry agents are absent from the Cost & Budgets page** (absent, not zero).
    Azure's usage metrics (`InputTokens`, `TotalTokens`, `ModelRequests`) are dimensioned by *model
    deployment*, not by agent, and Cost Management attributes spend to the resource, so there is no
    per-agent figure to import.
  - **No traffic metrics in this version.** Per-agent invocations, errors and latency exist only in
    Application Insights traces, which need extra setup and RBAC on the Azure side. Not implemented.
  - **Not Responsible-AI scored.** RAI scoring reads Bedrock Guardrails and CloudTrail, neither of
    which exists for an Azure agent, so such agents are marked *not scored* rather than shown as zero.
  - **No AWS compliance evidence.** Security Hub and AWS Config do not evaluate Azure-hosted agents
    (Security Hub's Azure connector reports tenant posture, not Foundry agents), so Foundry agents
    are covered by FlowAMP's own governance checks only.
- **Partial access across a tenant is expected, and is handled per project.** A project the service
  principal cannot read is skipped and named in the connector's coverage summary (`N project(s)
  synced, M unreadable: …`, listing up to five by name), and discovery continues normally in every
  other project. Agents already discovered in a project that has become
  unreadable are **not** marked inactive, because "denied" and "empty" are different things and only
  one of them means the agent is gone.
- **A subscription the service principal cannot enumerate is an invisible gap.** Nothing in the
  results reveals that the subscription exists, so FlowAMP will look complete when it is not. The
  connector's coverage is bounded by Azure role assignments made outside FlowAMP: if a Foundry
  account sits in a subscription your service principal has no assignment in, its agents are absent
  from the catalog with no warning. Reconcile the subscription list against Azure yourself before
  treating the Foundry inventory as whole.
- **Ephemeral Foundry agents are undiscoverable.** An agent assembled per call through the Foundry
  Responses API persists no resource, so no API can enumerate it - not FlowAMP's, not Microsoft's.
  This is an inherent blind spot of any inventory-based approach, not a gap FlowAMP can close.
- **Amazon Bedrock Agents are discovered but not cost-attributed.** Per-agent spend is keyed on the
  `flowamp:agentId` resource tag, which the scanner writes through the AgentCore control plane.
  Tagging a Bedrock agent needs `bedrock:TagResource`, which discovery deliberately does not hold
  (it is read-only on that inventory), so these agents appear in the catalog and are governed, but
  show no spend on the Cost & Budgets page.
- **Compliance frameworks come from AWS.** FlowAMP defines no framework of its own: frameworks are
  the Security Hub standards you enable and the conformance packs you deploy. Only the five FlowAMP
  governance checks are code-defined (`assetsSrc/lambda/discovery-handler/compliance_evidence.py`).
- **Conformance pack totals cover FlowAMP's account only.** Per-agent pack results from every
  account arrive through Security Hub, but the account-wide pass and fail counts on a pack's
  framework tile are read from FlowAMP's own account (see [Compliance](compliance.md#compliance)).
- **RAI / history-dependent signals:** `rai-scorer` derives from CloudWatch / CloudTrail; in a fresh
  account agents are reported as *not scored* until guardrail activity or CloudTrail events exist, and the
  `flowamp-rai-score` check reports *not available* until a score exists.
- **FinOps needs the cost-allocation tag activated.** Until `flowamp:agentId` is activated in Billing
  and Cost Explorer backfills (~24-48h), `finops-collector` runs cleanly and writes nothing. The
  Cost & Budgets page is empty until then; it is not a failure. A member account whose discovery role lacks
  `ce:GetCostAndUsage` is reported as unreadable and skipped.
- **Guardrail-dependent RAI signals need a `guardrailArn`.** Fairness and ethics read
  `AWS/Bedrock/Guardrails` → `InvocationsIntervened`, which is dimensioned by guardrail, not by agent.
  An agent with no attached guardrail produces no datapoints, so the scorer preserves its existing
  score rather than inventing one.
- **Budgets are not configurable yet.** The status engine evaluates per-agent budgets, but no page or
  API sets one, so budget reasons never appear.
