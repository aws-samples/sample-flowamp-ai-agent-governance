# Enforcement

## Enforcement coverage

FlowAMP's approve and deny are designed to be enforced at AgentCore Gateway: one Cedar `forbid`
in a policy engine attached to your gateways denies every call unless the calling agent is
authorized, while your own `permit` policies keep deciding who may use which tool or model. That
only works if the gateway can tell which agent is calling, so the **Governance → Enforcement** page
shows, per agent, the identity the gate would match on. By default it is read-only: FlowAMP changes
no gateway or policy unless you deploy with `-c enableEnforcementWrite=true` (see
[Applying the gate](#applying-the-gate-opt-in)).

| Agent | Identity | Coverage |
|---|---|---|
| AgentCore Runtime created with an IAM workload identity template | `originIdentity` (agent and workload identity, preview) | Ready |
| AgentCore Harness, or a runtime without a template, with its own execution role | The role | Ready |
| Any agent sharing its execution role with another | None: the gateway cannot tell them apart | Needs setup (a dedicated role, or a workload identity template) |
| Amazon EKS deployment | Its service account's Pod Identity role (or `originIdentity`) | Ready with a dedicated Pod Identity role; otherwise Needs setup |
| Microsoft Foundry agent | Its Entra agent identity, on a JWT gateway that trusts your tenant | Needs setup |
| Foundry agent without an Entra agent identity, an agent found only in AWS Agent Registry (other than EKS), or one with no execution role | None | Unsupported |
| Bedrock Agents Classic | | Out of scope |

An agent in an account or Region the check could not read shows **Not checked**.

The page also lists every gateway as an enforcement point: how it authenticates callers (only an
AWS IAM gateway identifies AWS agents) and whether a policy engine is attached, in Log only or
Enforce mode. A gateway that does not authenticate callers cannot be gated: the preview reports it as
unsupported. A harness cannot carry a workload identity template, so harnesses are identified by
their execution role. The check runs with the 6-hourly discovery sync and on **Check coverage** (in the Agent enforcement coverage section).

In member accounts the coverage check reads through the
[org discovery role](connectors/aws-organizations.md#org-discovery-role), which grants
`bedrock-agentcore:GetHarness`, `GetAgentRuntime`, `ListGateways`, `GetGateway`, `ListPolicyEngines`
and the EKS Pod Identity reads. An account whose role lacks them (deployed from an older template)
shows as **Not checked** until the StackSet is updated.

**Enforced gateways.** In the **Gateways** section (**+ Add gateway**, or **Enforce** on a listed
gateway) you choose which gateways FlowAMP's approve and deny are enforced on, any number of them, and
the policy engine each uses: the engine already attached, or an existing engine in the gateway's
account and Region (FlowAMP does not create engines). A gateway takes one policy engine, while one
engine can serve several gateways, so a tools gateway and an inference gateway can share one gate.
Each starts in Log only. Without `-c enableEnforcementWrite=true` this records intent only: nothing is
attached or written.

**Gate preview.** **Preview policy** (in **Gate Policy Preview**) shows the Cedar policy FlowAMP would apply to each enforced
gateway, generated from approve and deny decisions, and how it splits the fleet: agents allowed
through, agents denied, and authorized agents the gateway cannot identify, which the gate does not
protect. The allow list follows Authorization (and drops quarantined or
[compliance-blocked](compliance.md#compliance) agents; a budget hard stop will drop agents too once
per-agent budgets exist),
never the operating status, so a denied agent can always be re-admitted. Add **exempt callers**
(IAM roles of CI or operators that use the gateways but are not agents), or turning the gate on
would deny them too. FlowAMP's own discovery role is always exempt: AgentCore validates a policy
update by calling the gateway as the caller, so without it an enforcing gate would lock FlowAMP out
of updating its own gate. On a JWT gateway the gate matches Foundry agents on the Entra `oid` claim; treat
that path as unverified until you have tested it against your own gateway. The preview applies nothing.

### Applying the gate (opt-in)

Deploy with `-c enableEnforcementWrite=true` to let FlowAMP write
its gate. For each enforced gateway it then:

1. Writes FlowAMP's Cedar policies into the chosen policy engine and waits for each to be `ACTIVE`.
   A policy that fails stops the apply for that gateway; the previous version stays in place.
2. Only then, if the gateway had no policy engine, attaches the engine in the configured mode. Because
   an attached engine makes a gateway deny anything not permitted, FlowAMP first writes a baseline
   `permit` for that gateway, so its traffic is unchanged except for what the gate denies. When you
   attached the engine yourself, FlowAMP writes only its gate and your permits decide the rest.
3. Sets the gate's own enforcement mode from the configured mode (Log only or Enforce), so FlowAMP's
   Log only never changes how your other policies behave. In Enforce, agents the gate denies show as
   **Blocked**.

The gate is re-applied whenever its allow list can change: every approve, reject, deactivate,
decommission or restore on the Agents page, a registry event (such as a quarantine), each compliance
evidence refresh, saving the blocking list or the gateway list, the 6-hourly sync, and **Apply now**. FlowAMP never changes or deletes a policy it did not create (it
only replaces one of its own that failed to create).

What FlowAMP expects you to have done (it does not do these):

- **Create the gateway and the policy engine**, and choose them on the Enforcement page.
- **Route your agents' traffic through the gateway**: tools through gateway targets, and model calls
  through a gateway inference target if those should be gated too. A gate only sees what reaches
  its gateway; an agent that calls tools or models directly is not stopped by it.

**Gateways in member accounts (optional).** FlowAMP writes to a gateway in another account through
the org discovery role in that account, so that role needs the write permissions the shipped
read-only template does not grant. Add, in that account: `bedrock-agentcore:CreatePolicy`,
`UpdatePolicy`, `GetPolicy`, `ListPolicies`, `DeletePolicy` and `GetPolicyEngine` on its policy
engines; `UpdateGateway`, `ManageResourceScopedPolicy`, `InvokeGateway`, `ListGatewayTargets` and
`GetGatewayTarget` on its gateways; and `iam:PassRole` for the gateway's role to
`bedrock-agentcore.amazonaws.com`. Without them the gateway shows the AccessDenied that names the
missing permission. The member role is exempt from the gate automatically, for the same reason
FlowAMP's own role is. A gateway created by this stack (`flowamp-agent-management`) is also managed by
CloudFormation: if a later deploy changes that gateway, re-apply the gate afterwards.

