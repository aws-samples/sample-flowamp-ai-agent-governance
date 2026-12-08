# Connect AWS Agent Registry

## Connect AWS Agent Registry

[AWS Agent Registry](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/registry.html) is
where people find and consume agents, so FlowAMP reads it to answer the Listing question in
[Agent status](../agent-status.md#agent-status): is this agent listed, and in what state? The registry connector is not
an agent source. Discovery finds the agents; the connector records, for each one, every registry
record that describes it.

**It is on by default.** The first sync looks for registries in the stack Region (plus
`orgDiscoveryRegions`) and adds every `READY` one it can see. To choose them yourself, deploy with
`-c agentRegistryArns=<arn>,<arn>`, or edit the list afterwards: **Sources → AWS Agent Registry →
Edit**. From that panel you can add a registry by ARN, search for registries (**Find registries**),
disable or remove one, and sync. Changes take effect without a redeploy.

**Several registries are normal.** A Region can have one organization-scoped registry with active
auto-detection, one account-scoped registry per account, and any number of curated registries (by
team, stage or resource type). An agent can therefore have several records. **A listing in any
enabled registry counts**: the agent's Listing is the best state across all of them, so approving an
agent in a team catalog satisfies the requirement as well as approving it in the organization one.

How records are matched to agents:

- **Auto-detected AgentCore Runtime records** carry the resource ARN as their provenance
  `sourceId`, which matches the agent's platform ARN. A harness is detected as its backing
  `harness_<name>` runtime, which FlowAMP stores next to the harness ARN, so it matches too.
- **Manual records** (`AGENT` or `CUSTOM`) for agents auto-detection does not see, such as Microsoft
  Foundry or Bedrock Agents Classic agents, match when `customMetadata.flowampPlatformId` is set to the
  agent's platform ARN or resource id.
- **Agents only the registry can see become catalog agents.** FlowAMP discovery does not scan
  every platform the registry auto-detects (labeled Amazon EKS deployments, Amazon Quick agents,
  AWS DevOps Agent spaces), and a curator can add a manual record for anything. For those records
  the registry is the discovery source: each becomes an agent with the platform named from the
  record's source (for example *Amazon EKS*), Awaiting review like any newly discovered agent. An
  auto-detected record counts as running, since auto-detection keeps records in step with the live
  resources (platform status `DETECTED`, refreshed on each sync); a manual record's run state is
  unknown.
  When the record disappears from a registry that was read in full, the agent is marked inactive.
- **AgentCore records that match no agent** are not added. They are listed on the connector panel as
  *Listed but not discovered*, with their account: FlowAMP scans AgentCore, so an unmatched runtime
  means an account or Region discovery did not read, such as the management account, and adding it
  from the registry would hide that gap.
- **Tools** (Gateway, MCP and skill records) are listed in their own section of the connector panel.
  They are not agents and do not affect any agent's status.

**Registries in other accounts.** A registry owned by another account is read with FlowAMP's own
credentials once its owner shares it with the FlowAMP account through AWS RAM. The default read-only
permission (`AWSRAMDefaultPermissionAgentRegistryReadOnly`) is enough; see
[Sharing a registry across accounts](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/registry-cross-account-sharing.html).
FlowAMP needs no role in the owner account.

**What happens when something changes.** Changes arrive two ways:

- **Within seconds, from events.** The registry emits an Amazon EventBridge event when a record
  moves between Draft, Pending Approval, Approved, Rejected and Deprecated, and when it is
  quarantined. An EventBridge rule sends those to an SQS queue, and the discovery Lambda re-reads
  just the records named and updates their listings, so an approval or a quarantine shows on the
  agent at once. A quarantined listing makes the agent **Blocked**. Bursts are batched, each record
  is read once per batch, and what keeps failing lands in a dead-letter queue. Events are delivered
  to the registry owner's account, so this covers registries owned by the FlowAMP account; a
  registry shared from another account relies on the scheduled sync.
- **Every 6 hours, from a full read.** The scheduled discovery sync (also **Sync now** and
  **Discover agents**) re-reads every registry. It is the backstop for what emits no event: a record
  that is deleted, and a quarantine that is lifted.

A registry that cannot be read keeps its listings until it can be read again, so a throttled or
denied call never makes agents look unlisted. Removing or disabling a registry drops its listings
at once, and the affected agents are re-evaluated immediately.

The SDK bundled with the Lambda runtime can predate the AWS Agent Registry client. The discovery
Lambda therefore ships the service models it needs (`agent-registry-control` and
`bedrock-agentcore-control`, from a botocore release that reports quarantine status) and points the
runtime's SDK at them with `AWS_DATA_PATH`. No SDK is vendored and no build tool is needed.

Permissions: `agent-registry:ListRegistries`, `GetRegistry`, `ListRegistryRecords` and
`GetRegistryRecord` (the last only for manual records), on the discovery Lambda's role. FlowAMP never
writes to a registry. Set `-c discoveryMode=scan` to turn the connector off and drop the permissions.
