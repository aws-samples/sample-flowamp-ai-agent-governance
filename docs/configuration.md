# Configuration flags

## Configuration flags

Flags are CDK context values, passed as `-c <flag>=value`. The common ones:

```bash
npx cdk deploy -c deploySampleAgents=true       # 3 sample agents (adds SampleAgentHarnessArns)
npx cdk deploy -c seedSampleData=true           # demo catalog + simulated Okta/MuleSoft connectors
npx cdk deploy -c enableOrgDiscovery=false      # turn OFF cross-account org discovery
npx cdk deploy -c enableCostExplorer=false      # turn OFF the FinOps collector
npx cdk deploy -c deployUi=false                # API only, no S3/CloudFront UI
```

**Sample agents in a separate account** (e.g. an org member account, to exercise cross-account
discovery) can be deployed standalone - no platform, just the 3 sample harnesses:

```bash
npx cdk deploy -c samplesOnly=true SampleAgentsStack --profile <that-account>
```

Full reference:

| Flag | Default | Effect |
|---|---|---|
| `enableOrgDiscovery` | **`true`** | Cross-account org discovery: `organizations:ListAccounts` → assume a role per member account → list Bedrock Agents, AgentCore harnesses and AgentCore runtimes per region (FlowAMP's own account is covered by the discovery-scanner instead). **Requires FlowAMP to run in the org management or a delegated-admin account** (otherwise it returns nothing and surfaces a UI warning). Assumed role defaults to the read-only `FlowAMPOrgDiscoveryRole`, which you roll out to member accounts from the shipped StackSet template - see [Org discovery role](connectors/aws-organizations.md#org-discovery-role). Override with `-c orgDiscoveryRoleName=…`; regions with `-c orgDiscoveryRegions=us-east-1,us-west-2` (defaults to the stack region). |
| `discoveryMode` | **`hybrid`** | `hybrid`: discovery finds agents and the AWS Agent Registry connector records where each one is listed. `scan`: no registry is read, the connector stays off, and the registry IAM permissions are not granted. See [Connect AWS Agent Registry](connectors/agent-registry.md#connect-aws-agent-registry). |
| `enableEnforcementWrite` | `false` | Lets FlowAMP apply its approve/deny gate: write its Cedar policies into the policy engines of the gateways on the Enforcement page, and attach an engine to a gateway that has none. Off, the page only previews the gate. See [Enforcement coverage](enforcement.md#enforcement-coverage). |
| `agentRegistryArns` | none | Comma-separated registry ARNs to start the registry connector with. Used only until an operator saves a registry list on the Sources page. Without it, the first sync adds the `READY` registries it finds in the stack Region and `orgDiscoveryRegions`. |
| `enableCostExplorer` | **`true`** | Deploys `finops-collector` + the cost-allocation-tag activator. Real spend appears only after the `flowamp:agentId` tag is activated in Billing and CE backfills (~24-48h) - see [FinOps](cost.md#finops-real-cost-from-cost-explorer). |
| `deploySampleAgents` | `false` | Deploy 3 sample workload agents as real, discoverable AgentCore harnesses. |
| `samplesOnly` | `false` | Deploy only the three sample agents, as `SampleAgentsStack`, with no FlowAMP platform: for a member account, so a FlowAMP running elsewhere has cross-account agents to discover. Name the stack: `npx cdk deploy -c samplesOnly=true SampleAgentsStack`. |
| `seedSampleData` | `false` | Load a demo agent catalog (`source: demo-seed`), show the **Labs** pages (demo screens kept separate from the live ones), and enable the **simulated** Okta / MuleSoft connectors, plus, when `enableOrgDiscovery=false`, a simulated organization, for a populated UI without real agents. **Off by default so the catalog only ever contains agents that actually exist in your account** - those connectors return hardcoded illustrative data, not API results. The **Microsoft Foundry** connector is *not* gated by this flag: it makes real API calls and stays inert until you give it credentials ([setup](connectors/microsoft-foundry.md#connect-microsoft-foundry)). |
| `enableTransactionSearch` | `false` | Adds distributed **traces** for the Gateway's tool calls, on top of the request/response logs that are delivered either way. Off by default because enabling it is an **account-wide** change that moves span ingestion onto CloudWatch pricing (1% of spans indexed free) - see [Enable Transaction Search](https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/Enable-TransactionSearch.html). Safe to re-run where it is already on, and never disabled on stack delete. Also turns on **agent tracing** (below). |
| `enableAgentTracing` | `false` | Turns on tracing for FlowAMP's own agents (the management agent, the discovery scanner and the sample harnesses): a TRACES log delivery from each runtime to AWS X-Ray. Without it they send no spans, so CloudWatch Agent Observability shows nothing and AgentCore Evaluations has nothing to score. Requires CloudWatch Transaction Search in the account and Region, or the deploy fails and rolls back: set this flag where Transaction Search is already on, or use `enableTransactionSearch=true`, which turns it on and implies this flag. |
| `enableAiInventory` | **`true`** | The [AI Inventory](ai-inventory.md) page and its 6-hourly collector, which reads the AWS Security Hub AI inventory. `=false` leaves out the function, its schedule and its routes. |
| `deployGovernanceAgents` | **`true`** | The `discovery-scanner` runtime, with its invoker and the evaluation provisioner. Setting `=false` **disables what it provides, not just its provisioning**: discovery loses its agentic half (see below). It is the only way to drop the `uv` prerequisite, since the scanner is the only component needing a code bundle. |
| `orgDiscoveryRoleName` | `FlowAMPOrgDiscoveryRole` | Role assumed in each member account. `AWSControlTowerExecution` or `OrganizationAccountAccessRole` also work but grant administrator access, and synth warns. |
| `orgDiscoveryRegions` | stack Region | Comma-separated Regions scanned in each member account; the Agent Registry connector also looks for registries there. |
| `cdkNag` | `false` | Run the cdk-nag AwsSolutions checks during synth. |
| `deployUi` | **`true`** | The S3 + CloudFront web UI. Setting `=false` deploys the control plane without a front end, for an account where CloudFront is unavailable - a service control policy denying `cloudfront:CreateOriginAccessControl`, for instance, fails the whole stack and not just the UI. Everything else is unchanged; see below. |

> **Turning off `deployGovernanceAgents` removes capability, not just cost.** With
> `-c deployGovernanceAgents=false`:
>
> - **Discovery still runs, but stops being agentic.** The `discovery-handler` Lambda takes native
>   discovery back and makes the same three control-plane calls (`ListHarnesses`,
>   `ListAgentRuntimes`, `bedrock-agent:ListAgents`), so the catalog is still populated. What is lost
>   is the LLM classification: nothing infers `displayName`, `description`, `riskTier`, `capabilities`
>   or `suggestedOwner`, so rows arrive sparse at `pending-review` for a human to complete. Exactly
>   one component ever owns native discovery, so the two never double-write an agent.
> - **Online evaluations cannot be provisioned.** The evaluation provisioner is not deployed, so
>   `POST /evaluations/enable` and `/disable` do not exist.
>
> Chat, the AWS Agent Registry connector, compliance evidence and Responsible-AI scoring are
> unaffected (compliance evidence is read by the `discovery-handler` Lambda, not by an agent).
> Per-agent cost is affected: only the scanner writes the `flowamp:agentId` tag that Cost Explorer
> groups by, so in-account agents show no spend. The
> UI detects the missing scanner and routes the Discover button to the Lambda sync, rather than
> calling a route that does not exist. Deploy without the flag (or `=true`) to get the full platform.

> **Turning off `deployUi` removes the front end, nothing else.** With `-c deployUi=false` the
> site bucket, the distribution, the origin access control, the UI upload and the site-bucket drain
> are all skipped. The API, Cognito, the two core agents, discovery, compliance, FinOps and every
> scheduled job deploy and behave exactly as they do with the UI on. Two differences to plan for:
>
> - **`DemoUrl` is not output.** `ApiUrl` is the entry point, and `ApiAllowedOrigin` plus
>   `UserPoolClientId` are output in its place, which is what a front end you host yourself needs.
> - **The API's CORS preflight allows any origin.** The distribution domain is the only origin the
>   stack can name, so with no distribution it falls back to `*` rather than guessing at yours. CORS
>   is not the protection on this API: every data route carries the Cognito authorizer and the UI
>   authenticates with a bearer token rather than a cookie, so a page on another origin has no
>   credential to call with. Set your origin as both `allowedOrigins` and
>   `corsAllowOrigin` in `cdk/lib/team-stack.ts` once you know it.
>
> [Deploying without the UI](deployment.md#deploying-without-the-ui-no-cloudfront) has the `config.js` to put next to
> `assetsSrc/site/agent-management.html` if you serve the UI yourself.

> **Packaging - `uv` required.** The discovery-scanner *runtime* deploys by default (unless `-c deployGovernanceAgents=false`), so
> [`uv`](https://docs.astral.sh/uv/) must be on the machine that runs synth/deploy. They use
> AgentCore **direct code deployment** (Lambda-style shared responsibility: AWS provides the Python
> runtime, you package the deps). At synth time `cdk/lib/agent-bundle.ts` vendors its
> `requirements.txt` for linux/arm64 + cp312 (`uv pip install --python-platform aarch64-manylinux2014
> --target <bundle>`) and copies in the shared `flowamp_tools` / `flowamp_status`
> packages, so the uploaded zip is self-contained. **Docker is not required.**
>
> The *harnesses* (management agent, sample agents) need no packaging at all - they are pure
> configuration - so nothing is bundled for them. Watch the bundle size if you add dependencies to
> the scanner: direct-code packages are capped at
> [250 MB compressed / 750 MB uncompressed](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/bedrock-agentcore-limits.html),
> neither adjustable, and the uncompressed limit is the one that binds in practice (the current
> bundle sits near 170 MB unzipped, mostly ADOT and the Strands tool extras).
