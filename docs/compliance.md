# Compliance

## Compliance

FlowAMP does not evaluate infrastructure controls itself. It reads what AWS already evaluates and
joins it to the agents in the catalog, then adds five governance checks of its own:

- **AWS Security Hub CSPM** findings for the AgentCore and Bedrock controls (`BedrockAgentCore.*`,
  `Bedrock.*`), each with its severity and the standards it belongs to.
- **AWS Config conformance pack** results, for example the AWS-managed `NIST-AI-RMF` and `EU-AI-ACT`
  packs, each rule with the framework control IDs it maps to. Security Hub has no NIST AI RMF or EU
  AI Act standard; those frameworks come from the packs.
- **FlowAMP governance checks**, deterministic, with severity fixed in code (none is CRITICAL):

| Check | Severity | Passes when |
|---|---|---|
| `flowamp-owner-assigned` | HIGH | An owner is assigned |
| `flowamp-authorized` | MEDIUM | A person authorized the agent to run |
| `flowamp-registry-listed` | LOW | Its AWS Agent Registry listing is approved |
| `flowamp-guardrail` | HIGH | A harness model has a `guardrailConfig`, or FlowAMP's own account has an enforced guardrail. Only AWS harnesses can fail it; every other agent reports *not available*, because its guardrails live in its own code or platform. Enforced guardrails are read only in FlowAMP's account |
| `flowamp-rai-score` | MEDIUM | The Responsible-AI score is 80 or more (*not available* until scored) |

**How evidence joins to an agent.** A result counts against an agent only when it is about the
agent's own resources: its `platformArn`, a harness's backing runtime (AWS Config does not record
harnesses; it records the `harness_<name>` runtime behind one, by runtime id), and the gateways the
agent's tools go through. Everything else (CloudTrail, S3, IAM, KMS, account settings) is kept per
account as context and never blocks an agent. One rule reported by both Security Hub and a pack
counts once: items are grouped by the AWS Config rule behind them and labelled by the Security Hub
control id.

**When it refreshes.** With every discovery sync (the 6-hour schedule), and on demand with
**Refresh evidence** on the Compliance page (admins only, like any sync). Each agent gets one `EVIDENCE` row and a
`complianceSummary` on its `INFO` row; account results are stored as `PACK#` and `SH#` rows under
`FLOWAMP_COMPLIANCE`. The run's outcome (accounts covered, packs read, anything unreadable) is
recorded as the `compliance-evidence` connector and shown next to **Refresh evidence** on the
Compliance page.

**What blocks.** A failing Security Hub CRITICAL control on the agent's own resources, or a failing
id on the operator's **blocking list**, makes the agent **Blocked** ("Blocked by compliance: ...") and
drops it from the [FlowAMP gate's](enforcement.md#enforcement-coverage) allow list. The blocking list takes Security
Hub control ids, Config rule names or FlowAMP check ids; listing either a control or its rule covers
both. Edit it on the Compliance page or with `PUT /discovery/connectors/compliance`
`{"blockingControls": [...]}` (admins only). Other failing AWS controls give an Attention reason
("N controls failing: ..."). Passing, `INSUFFICIENT_DATA` and *not available* results never block,
and neither does evidence older than 8 days: it marks the status uncertain instead.

**What you see.** The Compliance page shows status tiles (Blocked, AWS controls failing, Governance
checks failing, Passing, No AWS evidence), a card per conformance pack, per Security Hub standard and
for FlowAMP checks, an agent table with each check's source, severity and framework controls, the
blocking list, the Responsible AI scores, and the account-level AI controls. The agent panel shows that
agent's evidence.

**Prerequisites.** FlowAMP enables none of these; without them the page shows FlowAMP checks only.

- An **AWS Config recorder** in every account and Region that runs agents (Security Hub CSPM
  controls and conformance packs both run on Config rules).
- **Security Hub CSPM** with a standard that includes the AgentCore and Bedrock controls.
- One or more **conformance packs**, for example `NIST-AI-RMF` or `EU-AI-ACT`.

**Multi-account: Security Hub is the single source.** FlowAMP reads Security Hub in its own account
and Region, twice: the Security Hub control findings, and the AWS Config rule evaluations that Config
sends to Security Hub, which include the conformance pack results. When FlowAMP's account is the
Security Hub administrator, both cover every member account, so no per-account read is needed. A
Config finding names its rule but not its pack, so the pack and its framework controls are taken
from the same packs in FlowAMP's account (the AWS-managed packs are identical everywhere).

Security Hub is read only in FlowAMP's Region. For agents in other Regions, enable Security Hub
cross-Region aggregation with FlowAMP's Region as the aggregation Region; without it, those agents
show FlowAMP checks only.

To cover member accounts:

- Enable the Security Hub standards in every account, ideally with Security Hub **central
  configuration** from the administrator.
- Deploy the packs to member accounts with a service-managed CloudFormation StackSet of
  `AWS::Config::ConformancePack` with `Source.SourceIdentifier` set to the pack (`NIST-AI-RMF`,
  `EU-AI-ACT`). `PutOrganizationConformancePack` accepts only a template, not a managed pack.
- Keep an AWS Config recorder in every account and Region that runs agents.

A finding keeps naming a standard after you disable it, until its control is next evaluated, which
can take days. So FlowAMP reads which standards are enabled in each account and Region its findings
come from, and drops the rest on the next refresh:

1. From the account itself (`GetEnabledStandards`): FlowAMP's account directly, member accounts
   through the org discovery role, which needs `securityhub:GetEnabledStandards`
   (in the shipped template; roll the updated template out by StackSet).
2. Otherwise from the account's central configuration policy, read by the delegated
   administrator. Service-managed standards (AWS Control Tower) are never in a policy, so they are
   kept.
3. Otherwise the findings keep every standard they name.

Account-level rows for an account or Region that stopped reporting, and for a deleted pack, are
removed on the next refresh. Each tile shows which accounts report it.

**IAM.** The `discovery-handler` role gains read-only `securityhub:GetFindings`,
`securityhub:GetEnabledStandards`, `securityhub:GetConfigurationPolicyAssociation`,
`securityhub:GetConfigurationPolicy`, `config:DescribeConformancePacks`,
`config:DescribeConformancePackCompliance` and `bedrock:ListEnforcedGuardrailsConfiguration`.

## How it works

The evidence pass is `sync_compliance_evidence` in `assetsSrc/lambda/discovery-handler/index.py`; the
parsing, joining and grouping rules are pure functions in `compliance_evidence.py` next to it.

1. **Index the catalog.** `index_resources` maps every resource that belongs to an agent to its agent
   id: the agent's `platformArn`, a harness's backing runtime (`backingRuntimeArn`), and the gateways
   its tools call (from enforcement coverage). Runtime and gateway ids (the ARN suffix) are indexed
   too, because AWS Config names a resource by id.
2. **Read this account's packs.** `DescribeConformancePacks` and `DescribeConformancePackCompliance`
   give each pack's rule list and the framework controls each rule maps to. `pack_rule_map` turns that
   into `{rule: {pack: [controls]}}`. These packs are the reference for every account, so a pack must
   also exist in FlowAMP's own account for member-account results to be attributed to it.
3. **Read Security Hub twice**, in FlowAMP's account and Region: control findings (`ProductName =
   Security Hub`, control ids `BedrockAgentCore.*` and `Bedrock.*`) and Config rule evaluations
   (`ProductName = Config`, resource ids starting `arn:aws:bedrock-agentcore:`). Both cover every member
   account when this account is the Security Hub administrator. `_enabled_standards_by_scope` then
   reads the enabled standards per account and Region (above), and `keep_standard` drops disabled
   standards from each finding.
4. **Join and group.** A control finding joins an agent only when it is about the agent's runtime, its
   harness's backing runtime, or a gateway its tools use; findings on other resources (including
   AgentCore memory) are kept as account-level context. A Config finding names its rule as `<rule>-conformance-pack-<pack id>`; the pack id
   differs per account, so the pack and controls come from step 2, and a rule in two packs yields one
   item per pack. `group_checks` then groups items by the Config rule behind them (a Security Hub
   finding names it in `ProductFields` as `securityhub-<rule>-<8 hex>`), labelled with the Security Hub
   control id when there is one.
5. **Add the FlowAMP checks** (`native_checks`) and **write**: one `EVIDENCE` row per agent, a
   `complianceSummary` on its `INFO` row (counts, failing check labels, up to 20), a
   `PACK#<account>#<region>#<pack>` row for each conformance pack in FlowAMP's own account and Region
   (counts and up to 300 failing rules), and an `SH#<account>#<region>` row per account and Region
   Security Hub reports (up to 200 account-level items), all under the `FLOWAMP_COMPLIANCE` partition.
6. **Recompute status and re-apply the gate.** `store.compliance_input` turns the evidence into the
   status engine's input: `blocking` (a failing Security Hub CRITICAL item, or any id on the blocking
   list; listing either the control or its rule covers both) and `failingControls`. Evidence older
   than 8 days never blocks and marks the status uncertain. A blocking check gives the reason "Blocked
   by compliance: ..." and drops the agent from the gate's allow list; other AWS failures give "N
   controls failing: ...".

An account that no AWS source covered in a run keeps its previous AWS evidence; only the FlowAMP checks
are refreshed for it, so a failed read never erases evidence.

### Responsible AI score

`assetsSrc/lambda/rai-scorer/index.py` runs daily and scores each AWS-native agent in this account on
four sub-scores, weighted equally: **fairness** (guardrail intervention rate, from
`AWS/Bedrock/Guardrails InvocationsIntervened`), **transparency** (CloudTrail events for the agent's
resources in the last 24 hours), **accountability** (error rate) and **ethics** (guardrail blocks for
harmful content and PII). Each sub-score starts from a fixed base and subtracts penalties, so an agent
with no live signal at all would get a plausible-looking number it never earned: such an agent is
stored as `raiScoreStatus: not-scored` with reason `no-signal`, agents on other platforms with
`platform-unsupported`, agents in other AWS accounts with `platform-cross-account`, and rows with no
platform with `platform-unknown`.

The score feeds the `flowamp-rai-score` check: 80 or more passes, a positive score below 80 fails, and no
score is *not available* (never blocks unless that check is on the blocking list).
