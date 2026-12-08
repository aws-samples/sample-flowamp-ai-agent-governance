# Evaluations

## Evaluations: AgentCore-native agent scoring

The **Quality** page (headed *Evaluations*) surfaces **Amazon Bedrock AgentCore Evaluations**: LLM-as-a-Judge scoring
of live agent sessions (goal success, correctness, helpfulness and tool-selection accuracy).
Enable and disable are available only with the default `deployGovernanceAgents`; with
`-c deployGovernanceAgents=false` the routes are not deployed.

- **Provisioning is runtime, not deploy-time.** The `eval-provisioner` Lambda creates one online
  evaluation config per core agent (`POST /evaluations/enable`), discovering each agent's live
  `-DEFAULT` trace log group at call time (its name carries a runtime-id suffix that only exists
  once the agent has run, so a deploy-time CFN resource can't reference it). `POST /evaluations/disable`
  pauses them.
- **Agents must emit OpenTelemetry spans.** AgentCore Evaluations scores OTEL spans (from `aws/spans`,
  via CloudWatch **Transaction Search**), not application logs. The management harness emits spans with
  no setup. The discovery-scanner runtime, which AgentCore direct-code deploy launches as a bare
  `python main.py`, re-execs itself under the ADOT auto-instrumentation entry point (guarded by
  `AGENT_OBSERVABILITY_ENABLED`, set on that runtime); the OpenInference processor then translates
  Strands' spans into the GenAI semantic conventions the evaluator reads.
- **Reading results.** `GET /evaluations` returns per-agent scores + a readiness preflight (Transaction
  Search active? spans present? config present?), so an empty page explains *why*. Scores appear after
  a covered agent runs a new session and AgentCore's recurring sampler grades it.
- **Prerequisite:** enable CloudWatch **Transaction Search** once per account/region (Console →
  CloudWatch → Application Signals → Transaction search, or the X-Ray `UpdateTraceSegmentDestination`
  API), or deploy with `-c enableTransactionSearch=true`, which enables it for you (an account and
  Region setting; see [Architecture](architecture.md#observability)). Evaluations are **per-account** - scored in whatever account the agents run in.

## How it works

`assetsSrc/lambda/eval-provisioner/index.py`:

- **Which agents.** `EVAL_SERVICE_NAMES` lists the core agents' OTEL service names:
  `harness_flowamp_management_agent` (a harness reports under its backing runtime's name) and
  `flowampDiscoveryScanner`.
- **One config per agent**, named `<serviceName>Eval` (truncated to 48 characters), with four built-in evaluators (GoalSuccessRate,
  Correctness, Helpfulness, ToolSelectionAccuracy), 100% sampling and a 5-minute session timeout.
  Disable sets the configs to `DISABLED` without deleting them.
- **Why not at deploy time.** The config names the agent's `-DEFAULT` trace log group, whose name has a
  runtime-id suffix that exists only after the agent first runs. The provisioner picks the group with
  the most recent event.
- **IAM.** The evaluation role needs both the bare log-group ARN and its `:*` form, plus
  `logs:DescribeIndexPolicies`, `logs:GetLogGroupFields` and `logs:DescribeFieldIndexes`.
- **Results and readiness** are read by `assetsSrc/lambda/data-handler/index.py`. Results land in
  `/aws/bedrock-agentcore/evaluations/results/<config-id>` and as metrics in
  `Bedrock-AgentCore/Evaluations`. `GET /evaluations` returns fleet scores plus readiness,
  `GET /agents/{agentId}/evaluations` one agent's scores, and `GET /evaluations/readiness` the
  preflight alone (`check_eval_readiness`: Transaction Search destination, configs present, results
  log groups present, agent trace groups present, recent span events via `FilterLogEvents`). It does
  not trust `storedBytes`, which reads 0 on streams that hold events.

## Evaluations in member accounts

Online evaluation configs, batch evaluation runs and the scores they publish live in the account
and Region of the agent they evaluate, so FlowAMP's own account sees only its own. The
`evaluations` sync in the discovery function reads every member account through the
[org discovery role](connectors/aws-organizations.md#org-discovery-role) and stores one row per
account and Region (`EVALS#<account>#<region>` under `FLOWAMP_EVALS`):

- online configs: name, agent (service name), evaluators, sampling, running or paused, any failure;
- batch runs: status, evaluators, and how many sessions completed out of how many were found. A run
  with 0 sessions found means the agent had no spans in the window it read;
- scores: the 24-hour average and sample count per agent and evaluator, from the
  `Bedrock-AgentCore/Evaluations` metrics.

It runs with the 6-hourly sync and on **Sync accounts** on the Quality page (administrators). The
Quality page lists every config and run under **Evaluations across accounts** and merges member
scores into **Scores by agent**, one row per agent and account. Judged sessions (the judge's
reasoning) are shown for FlowAMP's own agents only.

The member role needs `bedrock-agentcore:ListOnlineEvaluationConfigs`, `GetOnlineEvaluationConfig`,
`ListBatchEvaluations`, `GetBatchEvaluation`, `cloudwatch:ListMetrics` and `cloudwatch:GetMetricData`
(in the shipped template). An account whose role lacks them shows no evaluations; **Sources** marks
it "Role outdated", and **Evaluations across accounts** names the part it could not read.

**Spans.** Agents created since July 2026 send spans to a `spans` stream in their own runtime log
group rather than the shared `aws/spans` group; the readiness check looks in both. An agent sends
spans only when tracing is on for its runtime (a TRACES log delivery to AWS X-Ray) and its execution
role has `logs:PutResourcePolicy` on its log group. For FlowAMP's own agents the stack creates that
delivery with `-c enableTransactionSearch=true` or `-c enableAgentTracing=true`; without either,
their sessions are never scored.
